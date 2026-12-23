package sshclient

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"

	"neo-tsh/internal/protocol"
)

// Config configures a complete SSH session over Teleport ProxySSH.
type Config struct {
	ProxySSH        protocol.ProxySSHConfig
	Login           string
	TargetHost      string
	TargetCluster   string
	SSHPrivateKey   crypto.Signer
	SSHCert         *ssh.Certificate
	HostCAs         []ssh.PublicKey
	Command         []string
	AllocatePTY     bool // -t
	ForceNoPTY      bool // --no-tty
	NoRemoteExec    bool // -N
	Forwards        []PortForwardSpec
	ForwardAgent    bool // -A
	EscapeSequences bool
	Stdin           *os.File
	Stdout          io.Writer
	Stderr          io.Writer
	OnConnected     func()
	OnForwardReady  func(spec PortForwardSpec, listenAddr string)
	Debugf          func(format string, args ...any)
}

// Run opens a Teleport ProxySSH connection, authenticates with the user's SSH certificate,
// verifies the target node's host certificate against trusted Host CAs, and executes
// the requested shell, command, or port-forwarding session.
// Returns the remote command exit code (0 on success) and any transport/auth error.
func Run(ctx context.Context, cfg Config) (int, error) {
	if cfg.Login == "" {
		return 1, fmt.Errorf("SSH login username is required")
	}
	if cfg.SSHPrivateKey == nil || cfg.SSHCert == nil {
		return 1, fmt.Errorf("SSH private key and user certificate are required")
	}
	if len(cfg.HostCAs) == 0 {
		return 1, fmt.Errorf("no trusted SSH Host CA keys available (known_hosts missing or empty)")
	}

	baseSigner, err := ssh.NewSignerFromSigner(cfg.SSHPrivateKey)
	if err != nil {
		return 1, fmt.Errorf("create SSH signer: %w", err)
	}
	certSigner, err := ssh.NewCertSigner(cfg.SSHCert, baseSigner)
	if err != nil {
		return 1, fmt.Errorf("create SSH certificate signer: %w", err)
	}

	// 1. Open ProxySSH bidi gRPC stream to Teleport Proxy.
	proxyConn, err := protocol.DialProxySSH(ctx, cfg.ProxySSH)
	if err != nil {
		return 1, err
	}
	defer proxyConn.Close()

	// 2. Run SSH client handshake over the ProxySSH stream.
	sshCfg := &ssh.ClientConfig{
		User: cfg.Login,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(certSigner),
		},
		HostKeyCallback: BuildHostKeyCallback(cfg.HostCAs, cfg.TargetHost, cfg.TargetCluster),
		Timeout:         cfg.ProxySSH.DialTimeout,
	}
	if sshCfg.Timeout <= 0 {
		sshCfg.Timeout = 30 * time.Second
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(proxyConn, cfg.ProxySSH.TargetHostPort, sshCfg)
	if err != nil {
		return 1, fmt.Errorf("SSH handshake failed: %w", err)
	}
	sshClient := ssh.NewClient(clientConn, chans, reqs)
	defer sshClient.Close()

	if cfg.OnConnected != nil {
		cfg.OnConnected()
	}

	// Start periodic SSH keepalives (spec §6.1 step 5).
	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	go runKeepalives(sessionCtx, sshClient, 30*time.Second)

	// Start any -L local port forwards via direct-tcpip.
	for _, fwd := range cfg.Forwards {
		listenAddr, err := startLocalForward(sessionCtx, sshClient, fwd, cfg.Debugf)
		if err != nil {
			return 1, err
		}
		if cfg.OnForwardReady != nil {
			cfg.OnForwardReady(fwd, listenAddr)
		}
	}

	// Pure tunnel mode (-N): wait for context cancellation (Ctrl+C / SIGTERM) or SSH disconnect.
	if cfg.NoRemoteExec {
		connDone := make(chan error, 1)
		go func() {
			connDone <- sshClient.Wait()
		}()
		select {
		case <-ctx.Done():
			return 0, nil
		case err := <-connDone:
			if err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
				return 1, err
			}
			return 0, nil
		}
	}

	// Open SSH session channel on target node.
	sess, err := sshClient.NewSession()
	if err != nil {
		return 1, fmt.Errorf("open SSH session: %w", err)
	}
	defer sess.Close()

	// Optional agent forwarding (-A).
	if cfg.ForwardAgent {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if agConn, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
				defer agConn.Close()
				ag := agent.NewClient(agConn)
				if err := agent.ForwardToAgent(sshClient, ag); err == nil {
					_ = agent.RequestAgentForwarding(sess)
				}
			}
		}
	}

	isTTYIn := cfg.Stdin != nil && term.IsTerminal(int(cfg.Stdin.Fd()))
	wantPTY := false
	if cfg.AllocatePTY {
		wantPTY = true
	} else if !cfg.ForceNoPTY && len(cfg.Command) == 0 && isTTYIn {
		wantPTY = true
	}

	if wantPTY {
		return runPTYSession(sessionCtx, sess, cfg, isTTYIn)
	}
	return runExecSession(sessionCtx, sess, cfg)
}

func runExecSession(ctx context.Context, sess *ssh.Session, cfg Config) (int, error) {
	if cfg.Stdin != nil && !term.IsTerminal(int(cfg.Stdin.Fd())) {
		sess.Stdin = cfg.Stdin
	}
	sess.Stdout = cfg.Stdout
	sess.Stderr = cfg.Stderr

	cmdStr := strings.Join(cfg.Command, " ")
	if cmdStr == "" {
		if err := sess.Shell(); err != nil {
			return 1, err
		}
		done := make(chan error, 1)
		go func() {
			done <- sess.Wait()
		}()
		select {
		case runErr := <-done:
			return extractExitCode(runErr)
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
			return 130, nil
		}
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmdStr)
	}()
	select {
	case runErr := <-done:
		return extractExitCode(runErr)
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		_ = sess.Close()
		return 130, nil
	}
}

func runPTYSession(ctx context.Context, sess *ssh.Session, cfg Config, isTTYIn bool) (int, error) {
	width, height := 80, 24
	if isTTYIn {
		if w, h, err := term.GetSize(int(cfg.Stdin.Fd())); err == nil && w > 0 && h > 0 {
			width, height = w, h
		}
		oldState, err := term.MakeRaw(int(cfg.Stdin.Fd()))
		if err != nil {
			return 1, fmt.Errorf("enable raw terminal mode: %w", err)
		}
		defer func() {
			_ = term.Restore(int(cfg.Stdin.Fd()), oldState)
		}()
	}

	termEnv := os.Getenv("TERM")
	if termEnv == "" {
		termEnv = "xterm-256color"
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty(termEnv, height, width, modes); err != nil {
		return 1, fmt.Errorf("request PTY: %w", err)
	}

	if isTTYIn {
		stopResize := watchWindowResize(ctx, cfg.Stdin, sess)
		defer stopResize()
	}

	sess.Stdout = cfg.Stdout
	sess.Stderr = cfg.Stderr

	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return 1, fmt.Errorf("open session stdin pipe: %w", err)
	}

	cmdStr := strings.Join(cfg.Command, " ")
	if cmdStr == "" {
		if err := sess.Shell(); err != nil {
			return 1, fmt.Errorf("start remote shell: %w", err)
		}
	} else {
		if err := sess.Start(cmdStr); err != nil {
			return 1, fmt.Errorf("start remote command: %w", err)
		}
	}

	// Copy local stdin to remote PTY, handling ~. / ~? / ~~ escape sequences if enabled.
	disconnectCh := make(chan struct{})
	if cfg.Stdin != nil {
		go func() {
			defer stdinPipe.Close()
			if cfg.EscapeSequences && isTTYIn {
				copyWithEscapeSequences(stdinPipe, cfg.Stdin, cfg.Stderr, func() {
					close(disconnectCh)
					_ = sess.Close()
				})
			} else {
				_, _ = io.Copy(stdinPipe, cfg.Stdin)
			}
		}()
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- sess.Wait()
	}()

	select {
	case err := <-waitDone:
		return extractExitCode(err)
	case <-disconnectCh:
		return 0, nil
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		_ = sess.Close()
		return 130, nil
	}
}

func extractExitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	var missingErr *ssh.ExitMissingError
	if errors.As(err, &missingErr) {
		return 0, nil
	}
	return 1, err
}

func runKeepalives(ctx context.Context, client *ssh.Client, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				return
			}
		}
	}
}

// copyWithEscapeSequences implements OpenSSH's classic start-of-line escape sequences:
// ~. (disconnect), ~? (help), ~~ (send literal ~).
func copyWithEscapeSequences(dst io.Writer, src io.Reader, errOut io.Writer, onDisconnect func()) {
	atLineStart := true
	sawTilde := false
	buf := make([]byte, 256)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			var out []byte
			for i := 0; i < n; i++ {
				b := buf[i]
				if sawTilde {
					sawTilde = false
					switch b {
					case '.':
						if len(out) > 0 {
							_, _ = dst.Write(out)
						}
						fmt.Fprint(errOut, "\r\nConnection closed by ~.\r\n")
						onDisconnect()
						return
					case '?':
						if len(out) > 0 {
							_, _ = dst.Write(out)
							out = out[:0]
						}
						fmt.Fprint(errOut, "\r\nSupported escape sequences:\r\n  ~.  - terminate session\r\n  ~~  - send the escape character by typing it twice\r\n  ~?  - this message\r\n")
						atLineStart = true
						continue
					case '~':
						out = append(out, '~')
						atLineStart = false
						continue
					default:
						out = append(out, '~', b)
						atLineStart = (b == '\r' || b == '\n')
						continue
					}
				}
				if atLineStart && b == '~' {
					sawTilde = true
					continue
				}
				out = append(out, b)
				atLineStart = (b == '\r' || b == '\n')
			}
			if len(out) > 0 {
				if _, werr := dst.Write(out); werr != nil {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// BuildHostKeyCallback constructs a fail-closed ssh.HostKeyCallback that verifies
// the target node's SSH host certificate against the trusted Host CA checking keys
// (spec §6.1 step 4, 02-capabilities §3 MUST #6).
func BuildHostKeyCallback(hostCAs []ssh.PublicKey, targetHost, cluster string) ssh.HostKeyCallback {
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
			authBytes := auth.Marshal()
			for _, ca := range hostCAs {
				if bytes.Equal(authBytes, ca.Marshal()) {
					return true
				}
			}
			return false
		},
		HostKeyFallback: func(hostname string, _ net.Addr, _ ssh.PublicKey) error {
			return fmt.Errorf("host %q presented a bare SSH host key instead of a Host CA-signed certificate (fail-closed)", hostname)
		},
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		cert, ok := key.(*ssh.Certificate)
		if !ok {
			return checker.HostKeyFallback(hostname, remote, key)
		}
		if cert.CertType != ssh.HostCert {
			return fmt.Errorf("SSH host certificate has invalid type %d (expected host cert)", cert.CertType)
		}
		if !checker.IsHostAuthority(cert.SignatureKey, hostname) {
			return fmt.Errorf("SSH host certificate for %q is signed by an untrusted CA", targetHost)
		}

		// Strip port from hostname/targetHost for principal checks.
		candidates := candidateHostPrincipals(hostname, targetHost, cluster)
		var lastErr error
		for _, cand := range candidates {
			if err := checker.CheckCert(cand, cert); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
		if lastErr != nil {
			return fmt.Errorf("SSH host certificate verification failed for %q: %w", targetHost, lastErr)
		}
		return fmt.Errorf("SSH host certificate verification failed for %q", targetHost)
	}
}

func candidateHostPrincipals(hostname, targetHost, cluster string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(targetHost)
	if targetHost != "" && cluster != "" {
		base := targetHost
		if h, _, err := net.SplitHostPort(base); err == nil {
			base = h
		}
		add(base + "." + cluster)
	}
	add(hostname)
	if hostname != "" && cluster != "" {
		base := hostname
		if h, _, err := net.SplitHostPort(base); err == nil {
			base = h
		}
		add(base + "." + cluster)
	}
	return out
}
