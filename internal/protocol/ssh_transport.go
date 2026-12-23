package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	proxySSHALPN      = "teleport-proxy-ssh-grpc"
	proxySSHMethod    = "/teleport.transport.v1.TransportService/ProxySSH"
	proxySSHMaxChunk  = 16384 // Spec §6.1: MaxChunkSize = 16 KiB
	proxySSHMaxFrame  = 4 << 20
)

// ProxySSHConfig configures dialing a target SSH node through Teleport Proxy's
// TransportService.ProxySSH bidirectional gRPC stream (spec §6.1).
type ProxySSHConfig struct {
	ProxyWebAddr   string
	RootCluster    string // Cluster whose Host CA signs the proxy (for SNI & cert verification)
	TargetCluster  string // Target cluster passed in TargetHost.cluster (defaults to RootCluster)
	TargetHostPort string // "<host>:<port>" (port 0 asks proxy to resolve node's default SSH port)
	ClientCert     tls.Certificate
	HostCAPEMs     [][]byte
	DialTimeout    time.Duration
	Debugf         func(format string, args ...any)
}

// ProxySSHConn adapts a TransportService.ProxySSH gRPC stream into a standard net.Conn
// carrying raw SSH protocol bytes (spec §6.1).
type ProxySSHConn struct {
	FIPSEnabled bool

	cancel context.CancelFunc
	pw     *io.PipeWriter
	resp   *http.Response

	writeMu sync.Mutex
	readMu  sync.Mutex
	readBuf bytes.Buffer
	closed  bool

	agentMu sync.Mutex
	agentW  *io.PipeWriter
	agentR  *io.PipeReader
}

// DialProxySSH opens a Cluster-CA mTLS HTTP/2 gRPC bidi stream to
// /teleport.transport.v1.TransportService/ProxySSH and completes the TargetHost handshake.
func DialProxySSH(ctx context.Context, cfg ProxySSHConfig) (*ProxySSHConn, error) {
	if cfg.RootCluster == "" {
		return nil, fmt.Errorf("root cluster name is required for ProxySSH")
	}
	targetCluster := cfg.TargetCluster
	if targetCluster == "" {
		targetCluster = cfg.RootCluster
	}
	if cfg.TargetHostPort == "" {
		return nil, fmt.Errorf("target host:port is required for ProxySSH")
	}

	pool := x509.NewCertPool()
	added := 0
	for _, pemBytes := range cfg.HostCAPEMs {
		if pool.AppendCertsFromPEM(pemBytes) {
			added++
		}
	}
	if added == 0 {
		return nil, fmt.Errorf("no valid cluster Host CA certificates available")
	}

	encodedSNI := EncodeClusterName(cfg.RootCluster)
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 30 * time.Second
	}

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		ServerName:             encodedSNI,
		RootCAs:                pool,
		Certificates:           []tls.Certificate{cfg.ClientCert},
		// Spec §2.2 & §6.1: routing ALPN MUST precede h2.
		NextProtos: []string{proxySSHALPN, "h2"},
	}

	h2Transport := &http2.Transport{
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
			rawConn, err := d.DialContext(dialCtx, network, cfg.ProxyWebAddr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, tlsCfg.Clone())
			if err := tlsConn.HandshakeContext(dialCtx); err != nil {
				rawConn.Close()
				return nil, fmt.Errorf("ProxySSH cluster mTLS handshake failed: %w", err)
			}
			neg := tlsConn.ConnectionState().NegotiatedProtocol
			if neg != "" && neg != "h2" && neg != proxySSHALPN {
				tlsConn.Close()
				return nil, fmt.Errorf("unexpected negotiated ALPN protocol %q for ProxySSH", neg)
			}
			return tlsConn, nil
		},
	}

	streamCtx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()

	if cfg.Debugf != nil {
		cfg.Debugf("ProxySSH dialing %s (cluster=%q) via %s (SNI=%s)", cfg.TargetHostPort, targetCluster, cfg.ProxyWebAddr, encodedSNI)
	}

	endpoint := "https://" + encodedSNI + proxySSHMethod
	httpReq, err := http.NewRequestWithContext(streamCtx, http.MethodPost, endpoint, pr)
	if err != nil {
		cancel()
		pw.Close()
		pr.Close()
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/grpc")
	httpReq.Header.Set("TE", "trailers")

	// First client message MUST be ProxySSHRequest{dial_target: TargetHost{host_port, cluster}} (spec §6.1).
	dialMsg := encodeProxySSHDialTarget(cfg.TargetHostPort, targetCluster)
	initWriteErr := make(chan error, 1)
	go func() {
		initWriteErr <- writeGRPCFrame(pw, dialMsg)
	}()

	// Enforce dialTimeout on the initial RoundTrip + cluster details handshake only
	// (once connected, the SSH session stays open indefinitely until closed).
	type roundTripRes struct {
		resp *http.Response
		err  error
	}
	rtCh := make(chan roundTripRes, 1)
	go func() {
		r, e := h2Transport.RoundTrip(httpReq)
		rtCh <- roundTripRes{resp: r, err: e}
	}()

	var resp *http.Response
	select {
	case res := <-rtCh:
		if res.err != nil {
			cancel()
			pw.Close()
			return nil, fmt.Errorf("ProxySSH stream open failed: %w", res.err)
		}
		resp = res.resp
	case <-time.After(dialTimeout):
		cancel()
		pw.Close()
		return nil, fmt.Errorf("ProxySSH dial timed out after %s", dialTimeout)
	case <-ctx.Done():
		cancel()
		pw.Close()
		return nil, ctx.Err()
	}

	if werr := <-initWriteErr; werr != nil {
		cancel()
		resp.Body.Close()
		pw.Close()
		return nil, fmt.Errorf("ProxySSH send dial_target: %w", werr)
	}

	// Check immediate gRPC error status in response headers (e.g., Unauthenticated/PermissionDenied).
	if gErr := extractGRPCStatusError(resp.Header); gErr != nil {
		cancel()
		resp.Body.Close()
		pw.Close()
		return nil, gErr
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		pw.Close()
		return nil, fmt.Errorf("ProxySSH returned HTTP %d", resp.StatusCode)
	}

	// Read first server message: ProxySSHResponse{details: ClusterDetails{fips_enabled}} (spec §6.1).
	firstPayload, err := readGRPCFrame(resp.Body)
	if err != nil {
		// Server may close stream immediately with a gRPC trailer error (e.g. node not found / ambiguous).
		if gErr := extractGRPCStatusError(resp.Trailer); gErr != nil {
			cancel()
			resp.Body.Close()
			pw.Close()
			return nil, gErr
		}
		if gErr := extractGRPCStatusError(resp.Header); gErr != nil {
			cancel()
			resp.Body.Close()
			pw.Close()
			return nil, gErr
		}
		cancel()
		resp.Body.Close()
		pw.Close()
		return nil, fmt.Errorf("ProxySSH initial handshake failed: %w", err)
	}

	conn := &ProxySSHConn{
		cancel: cancel,
		pw:     pw,
		resp:   resp,
	}

	// Parse first message (may carry details, and defensively handle ssh bytes if server ever bundles them).
	fips, sshBytes, _ := decodeProxySSHResponse(firstPayload)
	conn.FIPSEnabled = fips
	if len(sshBytes) > 0 {
		conn.readBuf.Write(sshBytes)
	}

	return conn, nil
}

// Read implements net.Conn, reassembling incoming ProxySSHResponse.ssh frames into a raw SSH byte stream.
func (c *ProxySSHConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.readBuf.Len() == 0 {
		payload, err := readGRPCFrame(c.resp.Body)
		if err != nil {
			if gErr := extractGRPCStatusError(c.resp.Trailer); gErr != nil {
				return 0, gErr
			}
			return 0, err
		}
		_, sshBytes, agentBytes := decodeProxySSHResponse(payload)
		if len(agentBytes) > 0 {
			c.deliverAgentBytes(agentBytes)
		}
		if len(sshBytes) > 0 {
			c.readBuf.Write(sshBytes)
		}
	}
	return c.readBuf.Read(p)
}

// Write implements net.Conn, chunking raw SSH bytes into <=16 KiB ProxySSHRequest.ssh frames.
func (c *ProxySSHConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return 0, net.ErrClosed
	}

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > proxySSHMaxChunk {
			chunk = p[:proxySSHMaxChunk]
		}
		msg := encodeProxySSHFrame(2, chunk) // oneof frame: ssh = field 2
		if err := writeGRPCFrame(c.pw, msg); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// WriteAgentFrame sends raw SSH agent bytes over the ProxySSHRequest.agent oneof (field 3).
func (c *ProxySSHConn) WriteAgentFrame(p []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return net.ErrClosed
	}
	for len(p) > 0 {
		chunk := p
		if len(chunk) > proxySSHMaxChunk {
			chunk = p[:proxySSHMaxChunk]
		}
		msg := encodeProxySSHFrame(3, chunk) // oneof frame: agent = field 3
		if err := writeGRPCFrame(c.pw, msg); err != nil {
			return err
		}
		p = p[len(chunk):]
	}
	return nil
}

// EnableAgentReader returns a reader receiving incoming ProxySSHResponse.agent frames.
func (c *ProxySSHConn) EnableAgentReader() io.Reader {
	c.agentMu.Lock()
	defer c.agentMu.Unlock()
	if c.agentR == nil {
		c.agentR, c.agentW = io.Pipe()
	}
	return c.agentR
}

func (c *ProxySSHConn) deliverAgentBytes(b []byte) {
	c.agentMu.Lock()
	w := c.agentW
	c.agentMu.Unlock()
	if w != nil {
		_, _ = w.Write(b)
	}
}

// Close closes both directions of the ProxySSH gRPC stream cleanly.
func (c *ProxySSHConn) Close() error {
	c.writeMu.Lock()
	already := c.closed
	c.closed = true
	c.writeMu.Unlock()

	if !already {
		_ = c.pw.Close()
		c.cancel()
		_ = c.resp.Body.Close()
		c.agentMu.Lock()
		if c.agentW != nil {
			_ = c.agentW.Close()
		}
		c.agentMu.Unlock()
	}
	return nil
}

type dummyAddr string

func (a dummyAddr) Network() string { return "tcp" }
func (a dummyAddr) String() string  { return string(a) }

func (c *ProxySSHConn) LocalAddr() net.Addr                { return dummyAddr("127.0.0.1:0") }
func (c *ProxySSHConn) RemoteAddr() net.Addr               { return dummyAddr("teleport-proxy-ssh") }
func (c *ProxySSHConn) SetDeadline(_ time.Time) error      { return nil }
func (c *ProxySSHConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *ProxySSHConn) SetWriteDeadline(_ time.Time) error { return nil }

// --- Protobuf & gRPC framing helpers for teleport.transport.v1.ProxySSH ---

func encodeProxySSHDialTarget(hostPort, cluster string) []byte {
	var target pbEncoder
	target.appendString(1, hostPort)
	target.appendString(2, cluster)

	var req pbEncoder
	req.appendMessage(1, target.buf) // dial_target = field 1
	return req.buf
}

func encodeProxySSHFrame(fieldNum uint32, payload []byte) []byte {
	var frame pbEncoder
	frame.appendBytes(1, payload) // Frame.payload = field 1

	var req pbEncoder
	req.appendMessage(fieldNum, frame.buf) // ssh = 2, agent = 3
	return req.buf
}

func decodeProxySSHResponse(data []byte) (fipsEnabled bool, sshPayload []byte, agentPayload []byte) {
	fields, err := decodePBFields(data)
	if err != nil {
		return false, nil, nil
	}
	for _, f := range fields {
		switch f.Num {
		case 1: // details (ClusterDetails { fips_enabled = 1 })
			if df, err := decodePBFields(f.Bytes); err == nil {
				for _, d := range df {
					if d.Num == 1 && d.Varint != 0 {
						fipsEnabled = true
					}
				}
			}
		case 2: // ssh (Frame { payload = 1 })
			if ff, err := decodePBFields(f.Bytes); err == nil {
				for _, sub := range ff {
					if sub.Num == 1 {
						sshPayload = append(sshPayload, sub.Bytes...)
					}
				}
			}
		case 3: // agent (Frame { payload = 1 })
			if ff, err := decodePBFields(f.Bytes); err == nil {
				for _, sub := range ff {
					if sub.Num == 1 {
						agentPayload = append(agentPayload, sub.Bytes...)
					}
				}
			}
		}
	}
	return fipsEnabled, sshPayload, agentPayload
}

func writeGRPCFrame(w io.Writer, payload []byte) error {
	hdr := make([]byte, 5+len(payload))
	hdr[0] = 0
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	copy(hdr[5:], payload)
	_, err := w.Write(hdr)
	return err
}

func readGRPCFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("compressed gRPC stream frames are not supported")
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	if length > proxySSHMaxFrame {
		return nil, fmt.Errorf("gRPC frame length %d exceeds max %d", length, proxySSHMaxFrame)
	}
	if length == 0 {
		return nil, nil
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func extractGRPCStatusError(h http.Header) error {
	statusStr := h.Get("Grpc-Status")
	if statusStr == "" || statusStr == "0" {
		return nil
	}
	code, _ := strconv.Atoi(statusStr)
	msg := h.Get("Grpc-Message")
	if decoded, err := url.PathUnescape(msg); err == nil {
		msg = decoded
	}
	return &GRPCError{Code: code, Message: msg}
}
