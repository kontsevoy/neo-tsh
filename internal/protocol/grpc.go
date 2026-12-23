package protocol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

const apiDomain = "teleport.cluster.local"

// EncodeClusterName computes "<hex(clusterName)>.teleport.cluster.local" (spec §2.1).
func EncodeClusterName(clusterName string) string {
	return hex.EncodeToString([]byte(clusterName)) + "." + apiDomain
}

// AuthGRPCClient speaks minimal gRPC over HTTP/2 to proto.AuthService via
// Proxy ALPN TLS routing (spec §2.1, §2.2, §2.3).
type AuthGRPCClient struct {
	proxyAddr   string
	clusterName string
	encodedSNI  string
	httpClient  *http.Client
	debugf      func(format string, args ...any)
}

// AuthGRPCConfig configures a Cluster-CA mTLS Auth gRPC client.
type AuthGRPCConfig struct {
	ProxyWebAddr string
	ClusterName  string
	ClientCert   tls.Certificate
	HostCAPEMs   [][]byte
	Timeout      time.Duration
	Debugf       func(format string, args ...any)
}

// NewAuthGRPCClient creates a Cluster-CA mTLS gRPC client for proto.AuthService.
// Never uses InsecureSkipVerify; always verifies server against cluster Host CA certs.
func NewAuthGRPCClient(cfg AuthGRPCConfig) (*AuthGRPCClient, error) {
	if cfg.ClusterName == "" {
		return nil, fmt.Errorf("cluster name is required for Auth gRPC")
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

	encoded := EncodeClusterName(cfg.ClusterName)
	alpnProto := "teleport-auth@" + encoded
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultIOTimeout
	}

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		ServerName:             encoded,
		RootCAs:                pool,
		Certificates:           []tls.Certificate{cfg.ClientCert},
		// Spec §2.2 & §2.3: routing ALPN MUST precede h2.
		NextProtos: []string{alpnProto, "h2"},
	}

	h2Transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			rawConn, err := dialer.DialContext(ctx, network, cfg.ProxyWebAddr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, tlsCfg.Clone())
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				rawConn.Close()
				return nil, fmt.Errorf("cluster mTLS handshake failed: %w", err)
			}
			neg := tlsConn.ConnectionState().NegotiatedProtocol
			if neg != "" && neg != "h2" && neg != alpnProto {
				tlsConn.Close()
				return nil, fmt.Errorf("unexpected negotiated ALPN protocol %q", neg)
			}
			return tlsConn, nil
		},
	}

	return &AuthGRPCClient{
		proxyAddr:   cfg.ProxyWebAddr,
		clusterName: cfg.ClusterName,
		encodedSNI:  encoded,
		httpClient: &http.Client{
			Transport: h2Transport,
			Timeout:   timeout,
		},
		debugf: cfg.Debugf,
	}, nil
}

// GRPCError represents a non-OK gRPC status returned by proto.AuthService.
type GRPCError struct {
	Code    int
	Message string
}

func (e *GRPCError) Error() string {
	return fmt.Sprintf("gRPC error (code %d): %s", e.Code, e.Message)
}

func (c *AuthGRPCClient) invokeUnary(ctx context.Context, fullMethod string, reqPayload []byte) ([]byte, error) {
	if c.debugf != nil {
		c.debugf("gRPC %s (cluster=%q, %d bytes)", fullMethod, c.clusterName, len(reqPayload))
	}

	// Standard gRPC length-prefixed frame: 1 byte compressed(0) + 4-byte big-endian length + body.
	frame := make([]byte, 5+len(reqPayload))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(reqPayload)))
	copy(frame[5:], reqPayload)

	endpoint := "https://" + c.encodedSNI + fullMethod
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read gRPC response: %w", err)
	}

	statusStr := resp.Trailer.Get("Grpc-Status")
	if statusStr == "" {
		statusStr = resp.Header.Get("Grpc-Status")
	}
	msgStr := resp.Trailer.Get("Grpc-Message")
	if msgStr == "" {
		msgStr = resp.Header.Get("Grpc-Message")
	}
	if decoded, err := url.PathUnescape(msgStr); err == nil {
		msgStr = decoded
	}

	if statusStr != "" && statusStr != "0" {
		code, _ := strconv.Atoi(statusStr)
		return nil, &GRPCError{Code: code, Message: msgStr}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gRPC HTTP status %d", resp.StatusCode)
	}
	if len(body) < 5 {
		return nil, nil
	}
	if body[0] != 0 {
		return nil, fmt.Errorf("compressed gRPC responses are not supported")
	}
	msgLen := binary.BigEndian.Uint32(body[1:5])
	if int(5+msgLen) > len(body) {
		return nil, fmt.Errorf("truncated gRPC frame (want %d, got %d)", msgLen, len(body)-5)
	}
	return body[5 : 5+msgLen], nil
}

// CertUsage mirrors proto.UserCertsRequest.CertUsage (proto-minimal authservice.proto).
type CertUsage int32

const (
	CertUsageAll        CertUsage = 0
	CertUsageSSH        CertUsage = 1
	CertUsageKubernetes CertUsage = 2
	CertUsageDatabase   CertUsage = 3
	CertUsageApp        CertUsage = 4
)

// CertPurpose mirrors proto.UserCertsRequest.CertPurpose.
type CertPurpose int32

const (
	CertPurposeUnspecified    CertPurpose = 0
	CertPurposeLoginCerts     CertPurpose = 1
	CertPurposeSingleUseCerts CertPurpose = 2
)

// UserCertsRequest mirrors proto.UserCertsRequest (exact field numbers from proto-minimal).
type UserCertsRequest struct {
	Username          string
	Expires           time.Time
	Format            string
	RouteToCluster    string
	AccessRequests    []string
	KubernetesCluster string
	NodeName          string
	SSHLogin          string
	Usage             CertUsage
	Purpose           CertPurpose
	SSHPublicKey      []byte
	TLSPublicKey      []byte
	// Optional MFA response for Purpose=SINGLE_USE_CERTS (spec §5.1, §5.2).
	TOTPCode        string
	WebAuthnResp    *WebAuthnAssertionResponse
	BrowserMFAResp  *BrowserMFAResponse
}

// ReissuedCerts mirrors proto.Certs (exact field numbers from proto-minimal).
type ReissuedCerts struct {
	SSH        []byte
	TLS        []byte
	TLSCACerts [][]byte
	SSHCACerts [][]byte
}

// GenerateUserCerts invokes /proto.AuthService/GenerateUserCerts (spec §5.1).
func (c *AuthGRPCClient) GenerateUserCerts(ctx context.Context, req UserCertsRequest) (*ReissuedCerts, error) {
	var enc pbEncoder
	enc.appendString(2, req.Username)
	enc.appendTimestamp(3, req.Expires)
	enc.appendString(4, req.Format)
	enc.appendString(5, req.RouteToCluster)
	for _, ar := range req.AccessRequests {
		enc.appendString(6, ar)
	}
	enc.appendString(7, req.KubernetesCluster)
	enc.appendString(9, req.NodeName)
	enc.appendInt32(10, int32(req.Usage))
	if req.TOTPCode != "" || req.WebAuthnResp != nil || req.BrowserMFAResp != nil {
		mfaBytes, err := encodeSessionMFAResponsePB(req.TOTPCode, req.WebAuthnResp, req.BrowserMFAResp)
		if err != nil {
			return nil, err
		}
		enc.appendMessage(18, mfaBytes)
	}
	enc.appendString(19, req.SSHLogin)
	enc.appendInt32(21, int32(req.Purpose))
	enc.appendBytes(22, req.SSHPublicKey)
	enc.appendBytes(23, req.TLSPublicKey)

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/GenerateUserCerts", enc.buf)
	if err != nil {
		return nil, err
	}

	fields, err := decodePBFields(raw)
	if err != nil {
		return nil, fmt.Errorf("decode Certs response: %w", err)
	}
	out := &ReissuedCerts{}
	for _, f := range fields {
		switch f.Num {
		case 1:
			out.SSH = append([]byte(nil), f.Bytes...)
		case 2:
			out.TLS = append([]byte(nil), f.Bytes...)
		case 3:
			out.TLSCACerts = append(out.TLSCACerts, append([]byte(nil), f.Bytes...))
		case 4:
			out.SSHCACerts = append(out.SSHCACerts, append([]byte(nil), f.Bytes...))
		}
	}
	return out, nil
}

// RequestState mirrors types.RequestState (proto-minimal types.proto).
type RequestState int32

const (
	RequestStateNone     RequestState = 0
	RequestStatePending  RequestState = 1
	RequestStateApproved RequestState = 2
	RequestStateDenied   RequestState = 3
	RequestStatePromoted RequestState = 4
)

func (s RequestState) String() string {
	switch s {
	case RequestStatePending:
		return "PENDING"
	case RequestStateApproved:
		return "APPROVED"
	case RequestStateDenied:
		return "DENIED"
	case RequestStatePromoted:
		return "PROMOTED"
	default:
		return "NONE"
	}
}

// AccessRequest represents a decoded types.AccessRequestV3.
type AccessRequest struct {
	ID                 string
	User               string
	Roles              []string
	State              RequestState
	Created            time.Time
	Expires            time.Time
	RequestReason      string
	ResolveReason      string
	SuggestedReviewers []string
}

// CreateAccessRequest invokes /proto.AuthService/CreateAccessRequestV2 (spec §5.4).
func (c *AuthGRPCClient) CreateAccessRequest(ctx context.Context, user string, roles []string, reason string, reviewers []string) (*AccessRequest, error) {
	reqID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}

	var meta pbEncoder
	meta.appendString(1, reqID)
	meta.appendString(2, "default")

	var spec pbEncoder
	spec.appendString(1, user)
	for _, r := range roles {
		r = strings.TrimSpace(r)
		if r != "" {
			spec.appendString(2, r)
		}
	}
	spec.appendInt32(3, int32(RequestStatePending))
	spec.appendString(6, reason)
	for _, rev := range reviewers {
		rev = strings.TrimSpace(rev)
		if rev != "" {
			spec.appendString(13, rev)
		}
	}

	var ar pbEncoder
	ar.appendString(1, "access_request")
	ar.appendString(3, "v3")
	ar.appendMessage(4, meta.buf)
	ar.appendMessage(5, spec.buf)

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/CreateAccessRequestV2", ar.buf)
	if err != nil {
		return nil, err
	}
	return decodeAccessRequestV3(raw)
}

// GetAccessRequest fetches a single access request by ID via ListAccessRequests (spec §5.4).
func (c *AuthGRPCClient) GetAccessRequest(ctx context.Context, id string) (*AccessRequest, error) {
	var filter pbEncoder
	filter.appendString(1, id)
	filter.appendInt32(5, 1) // Scope: MY_REQUESTS

	var req pbEncoder
	req.appendMessage(1, filter.buf)
	req.appendInt32(4, 10)

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/ListAccessRequests", req.buf)
	if err != nil {
		return nil, err
	}
	fields, err := decodePBFields(raw)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if f.Num == 1 {
			ar, err := decodeAccessRequestV3(f.Bytes)
			if err != nil {
				return nil, err
			}
			if ar.ID == id {
				return ar, nil
			}
		}
	}
	return nil, fmt.Errorf("access request %q not found", id)
}

func decodeAccessRequestV3(data []byte) (*AccessRequest, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return nil, err
	}
	out := &AccessRequest{}
	for _, f := range fields {
		switch f.Num {
		case 4: // Metadata
			mfields, err := decodePBFields(f.Bytes)
			if err != nil {
				return nil, err
			}
			for _, mf := range mfields {
				if mf.Num == 1 {
					out.ID = string(mf.Bytes)
				}
			}
		case 5: // Spec
			sfields, err := decodePBFields(f.Bytes)
			if err != nil {
				return nil, err
			}
			for _, sf := range sfields {
				switch sf.Num {
				case 1:
					out.User = string(sf.Bytes)
				case 2:
					out.Roles = append(out.Roles, string(sf.Bytes))
				case 3:
					out.State = RequestState(sf.Varint)
				case 4:
					out.Created = decodePBTimestamp(sf.Bytes)
				case 5:
					out.Expires = decodePBTimestamp(sf.Bytes)
				case 6:
					out.RequestReason = string(sf.Bytes)
				case 7:
					out.ResolveReason = string(sf.Bytes)
				case 13:
					out.SuggestedReviewers = append(out.SuggestedReviewers, string(sf.Bytes))
				}
			}
		}
	}
	return out, nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// HeadlessAuthState mirrors types.HeadlessAuthenticationState (proto-minimal types.proto).
type HeadlessAuthState int32

const (
	HeadlessStateUnspecified HeadlessAuthState = 0
	HeadlessStatePending     HeadlessAuthState = 1
	HeadlessStateDenied      HeadlessAuthState = 2
	HeadlessStateApproved    HeadlessAuthState = 3
)

func (s HeadlessAuthState) String() string {
	switch s {
	case HeadlessStatePending:
		return "PENDING"
	case HeadlessStateDenied:
		return "DENIED"
	case HeadlessStateApproved:
		return "APPROVED"
	default:
		return "UNSPECIFIED"
	}
}

// HeadlessAuthResource mirrors types.HeadlessAuthentication (proto-minimal types.proto).
type HeadlessAuthResource struct {
	ID              string
	User            string
	State           HeadlessAuthState
	ClientIPAddress string
	Expires         time.Time
	SSHPublicKey    []byte
	TLSPublicKey    []byte
}

// GetHeadlessAuthentication invokes /proto.AuthService/GetHeadlessAuthentication (spec §3.6).
func (c *AuthGRPCClient) GetHeadlessAuthentication(ctx context.Context, id string) (*HeadlessAuthResource, error) {
	var req pbEncoder
	req.appendString(1, id)

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/GetHeadlessAuthentication", req.buf)
	if err != nil {
		return nil, err
	}
	return decodeHeadlessAuth(raw)
}

// CreateHeadlessAuthenticateChallenge invokes /proto.AuthService/CreateAuthenticateChallenge
// with Request{ContextUser:{}} and ChallengeExtensions{scope=HEADLESS_LOGIN(3), allow_reuse=NO(2)} (spec §3.6, §5.2).
func (c *AuthGRPCClient) CreateHeadlessAuthenticateChallenge(ctx context.Context) (*WebAuthnCredentialAssertion, error) {
	var ext pbEncoder
	ext.appendInt32(1, 3) // CHALLENGE_SCOPE_HEADLESS_LOGIN = 3
	ext.appendInt32(2, 2) // CHALLENGE_ALLOW_REUSE_NO = 2

	var req pbEncoder
	// oneof Request: ContextUser = field 3 (empty message, explicitly written with length 0)
	req.appendTag(3, wireBytes)
	req.appendVarint(0)
	req.appendMessage(6, ext.buf)

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/CreateAuthenticateChallenge", req.buf)
	if err != nil {
		return nil, err
	}
	return decodeWebAuthnChallengeFromMFA(raw)
}

// UpdateHeadlessAuthenticationState invokes /proto.AuthService/UpdateHeadlessAuthenticationState (spec §3.6).
// When state is HeadlessStateApproved, assertion MUST be non-nil (fresh scope-3 WebAuthn assertion).
// When state is HeadlessStateDenied, assertion is omitted (no MFA required).
func (c *AuthGRPCClient) UpdateHeadlessAuthenticationState(ctx context.Context, id string, state HeadlessAuthState, assertion *WebAuthnAssertionResponse) error {
	var req pbEncoder
	req.appendString(1, id)
	req.appendInt32(2, int32(state))

	if state == HeadlessStateApproved {
		if assertion == nil {
			return fmt.Errorf("fresh WebAuthn assertion is required to approve a headless request")
		}
		mfaBytes, err := encodeWebAuthnMFAResponsePB(assertion)
		if err != nil {
			return err
		}
		req.appendMessage(3, mfaBytes)
	}

	_, err := c.invokeUnary(ctx, "/proto.AuthService/UpdateHeadlessAuthenticationState", req.buf)
	return err
}

func decodeHeadlessAuth(data []byte) (*HeadlessAuthResource, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return nil, fmt.Errorf("decode HeadlessAuthentication: %w", err)
	}
	out := &HeadlessAuthResource{}
	for _, f := range fields {
		switch f.Num {
		case 1: // header (ResourceHeader -> Metadata field 4 -> Name=1, Expires=6)
			hfields, err := decodePBFields(f.Bytes)
			if err != nil {
				return nil, err
			}
			for _, hf := range hfields {
				if hf.Num == 4 {
					mfields, err := decodePBFields(hf.Bytes)
					if err != nil {
						return nil, err
					}
					for _, mf := range mfields {
						switch mf.Num {
						case 1:
							out.ID = string(mf.Bytes)
						case 6:
							out.Expires = decodePBTimestamp(mf.Bytes)
						}
					}
				}
			}
		case 2:
			out.User = string(f.Bytes)
		case 4:
			out.State = HeadlessAuthState(f.Varint)
		case 6:
			out.ClientIPAddress = string(f.Bytes)
		case 7:
			out.SSHPublicKey = append([]byte(nil), f.Bytes...)
		case 8:
			out.TLSPublicKey = append([]byte(nil), f.Bytes...)
		}
	}
	return out, nil
}

func decodeWebAuthnChallengeFromMFA(data []byte) (*WebAuthnCredentialAssertion, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return nil, fmt.Errorf("decode MFAAuthenticateChallenge: %w", err)
	}
	for _, f := range fields {
		if f.Num == 3 { // WebauthnChallenge (webauthn.CredentialAssertion)
			caFields, err := decodePBFields(f.Bytes)
			if err != nil {
				return nil, err
			}
			for _, caf := range caFields {
				if caf.Num == 1 { // PublicKeyCredentialRequestOptions
					pkFields, err := decodePBFields(caf.Bytes)
					if err != nil {
						return nil, err
					}
					var opts WebAuthnPublicKeyRequestOptions
					for _, pf := range pkFields {
						switch pf.Num {
						case 1:
							// Normalize raw protobuf bytes to standard base64 matching HTTP challenge shape.
							opts.Challenge = base64.StdEncoding.EncodeToString(pf.Bytes)
						case 2:
							opts.Timeout = int64(pf.Varint)
						case 3:
							opts.RPID = string(pf.Bytes)
						case 4: // CredentialDescriptor {type=1, id=2}
							dfields, err := decodePBFields(pf.Bytes)
							if err != nil {
								return nil, err
							}
							var desc WebAuthnCredentialDesc
							for _, df := range dfields {
								switch df.Num {
								case 1:
									desc.Type = string(df.Bytes)
								case 2:
									desc.ID = base64.StdEncoding.EncodeToString(df.Bytes)
								}
							}
							opts.AllowCredentials = append(opts.AllowCredentials, desc)
						case 6:
							opts.UserVerification = string(pf.Bytes)
						}
					}
					return &WebAuthnCredentialAssertion{PublicKey: opts}, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("server did not return a WebAuthn challenge for headless approval (TOTP is not accepted for headless approval)")
}

func encodeWebAuthnMFAResponsePB(a *WebAuthnAssertionResponse) ([]byte, error) {
	rawID, err := base64.RawURLEncoding.DecodeString(a.RawID)
	if err != nil {
		return nil, fmt.Errorf("decode rawId: %w", err)
	}
	cdJSON, err := base64.RawURLEncoding.DecodeString(a.Response.ClientDataJSON)
	if err != nil {
		return nil, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	authData, err := base64.RawURLEncoding.DecodeString(a.Response.AuthenticatorData)
	if err != nil {
		return nil, fmt.Errorf("decode authenticatorData: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(a.Response.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	var userHandle []byte
	if a.Response.UserHandle != "" {
		userHandle, err = base64.RawURLEncoding.DecodeString(a.Response.UserHandle)
		if err != nil {
			return nil, fmt.Errorf("decode userHandle: %w", err)
		}
	}

	var inner pbEncoder
	inner.appendBytes(1, cdJSON)
	inner.appendBytes(2, authData)
	inner.appendBytes(3, sig)
	inner.appendBytes(4, userHandle)

	var car pbEncoder
	car.appendString(1, a.Type)
	car.appendBytes(2, rawID)
	car.appendMessage(3, inner.buf)

	var mfa pbEncoder
	mfa.appendMessage(3, car.buf) // oneof Response: Webauthn = field 3
	return mfa.buf, nil
}

// SessionMFAChallenge holds decoded per-session MFA challenges from CreateAuthenticateChallenge (spec §5.2).
type SessionMFAChallenge struct {
	Required          bool
	MFARequiredEnum   int32 // 0=unspecified, 1=YES, 2=NO
	HasTOTP           bool
	WebAuthn          *WebAuthnCredentialAssertion
	BrowserRequestID  string
}

// IsMFARequiredForNode invokes /proto.AuthService/IsMFARequired for an SSH node+login target (spec §5.2).
func (c *AuthGRPCClient) IsMFARequiredForNode(ctx context.Context, node, login string) (bool, error) {
	var nl pbEncoder
	nl.appendString(1, node)
	nl.appendString(2, login)

	var req pbEncoder
	req.appendMessage(3, nl.buf) // oneof Target: Node = field 3

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/IsMFARequired", req.buf)
	if err != nil {
		return false, err
	}
	fields, err := decodePBFields(raw)
	if err != nil {
		return false, err
	}
	var required bool
	var enumVal int32
	for _, f := range fields {
		switch f.Num {
		case 1:
			required = f.Varint != 0
		case 2:
			enumVal = int32(f.Varint)
		}
	}
	if enumVal == 1 { // MFA_REQUIRED_YES
		return true, nil
	}
	if enumVal == 2 { // MFA_REQUIRED_NO
		return false, nil
	}
	return required, nil
}

// CreateSessionMFAChallenge invokes /proto.AuthService/CreateAuthenticateChallenge for a per-session
// SSH target with ContextUser, MFARequiredCheck(Node{node,login}), and ChallengeExtensions{USER_SESSION(6), NO(2)}.
func (c *AuthGRPCClient) CreateSessionMFAChallenge(ctx context.Context, node, login, browserRedirectURL string) (*SessionMFAChallenge, error) {
	var nl pbEncoder
	nl.appendString(1, node)
	nl.appendString(2, login)

	var mfaCheck pbEncoder
	mfaCheck.appendMessage(3, nl.buf)

	var ext pbEncoder
	ext.appendInt32(1, 6) // CHALLENGE_SCOPE_USER_SESSION = 6
	ext.appendInt32(2, 2) // CHALLENGE_ALLOW_REUSE_NO = 2

	var req pbEncoder
	// oneof Request: ContextUser = field 3 (empty message)
	req.appendTag(3, wireBytes)
	req.appendVarint(0)
	req.appendMessage(5, mfaCheck.buf)
	req.appendMessage(6, ext.buf)
	if browserRedirectURL != "" {
		req.appendString(9, browserRedirectURL)
	}

	raw, err := c.invokeUnary(ctx, "/proto.AuthService/CreateAuthenticateChallenge", req.buf)
	if err != nil {
		return nil, err
	}
	return decodeSessionMFAChallenge(raw)
}

func decodeSessionMFAChallenge(data []byte) (*SessionMFAChallenge, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return nil, fmt.Errorf("decode MFAAuthenticateChallenge: %w", err)
	}
	out := &SessionMFAChallenge{}
	for _, f := range fields {
		switch f.Num {
		case 2: // TOTPChallenge (present even if empty bytes)
			out.HasTOTP = true
		case 3: // WebauthnChallenge
			if wa, err := decodeWebAuthnChallengeFromMFA(data); err == nil {
				out.WebAuthn = wa
			}
		case 4: // MFARequired enum
			out.MFARequiredEnum = int32(f.Varint)
			out.Required = out.MFARequiredEnum == 1
		case 6: // BrowserMFAChallenge { request_id = 1 }
			if bf, err := decodePBFields(f.Bytes); err == nil {
				for _, b := range bf {
					if b.Num == 1 {
						out.BrowserRequestID = string(b.Bytes)
					}
				}
			}
		}
	}
	return out, nil
}

func encodeSessionMFAResponsePB(totpCode string, webauthnResp *WebAuthnAssertionResponse, browserResp *BrowserMFAResponse) ([]byte, error) {
	if totpCode != "" {
		var tr pbEncoder
		tr.appendString(1, totpCode)
		var mfa pbEncoder
		mfa.appendMessage(2, tr.buf) // oneof Response: TOTP = field 2
		return mfa.buf, nil
	}
	if webauthnResp != nil {
		return encodeWebAuthnMFAResponsePB(webauthnResp)
	}
	if browserResp != nil && browserResp.WebAuthnResponse != nil {
		waBytes, err := encodeWebAuthnMFAResponsePB(browserResp.WebAuthnResponse)
		if err != nil {
			return nil, err
		}
		// Extract the inner CredentialAssertionResponse bytes from field 3 of waBytes.
		fields, err := decodePBFields(waBytes)
		if err != nil || len(fields) == 0 {
			return nil, fmt.Errorf("encode browser MFA response: invalid webauthn payload")
		}
		var br pbEncoder
		br.appendString(1, browserResp.RequestID)
		br.appendMessage(2, fields[0].Bytes)

		var mfa pbEncoder
		mfa.appendMessage(5, br.buf) // oneof Response: Browser = field 5
		return mfa.buf, nil
	}
	return nil, fmt.Errorf("empty MFA response")
}

// NodeInfo represents an SSH node returned by proto.AuthService/ListUnifiedResources (spec §5.3).
type NodeInfo struct {
	UUID            string            `json:"uuid" yaml:"uuid"`
	Hostname        string            `json:"hostname" yaml:"hostname"`
	Addr            string            `json:"addr,omitempty" yaml:"addr,omitempty"`
	PublicAddrs     []string          `json:"public_addrs,omitempty" yaml:"public_addrs,omitempty"`
	UseTunnel       bool              `json:"use_tunnel,omitempty" yaml:"use_tunnel,omitempty"`
	Version         string            `json:"version,omitempty" yaml:"version,omitempty"`
	Labels          map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	DynamicLabels   map[string]string `json:"dynamic_labels,omitempty" yaml:"dynamic_labels,omitempty"`
	Logins          []string          `json:"logins,omitempty" yaml:"logins,omitempty"`
	RequiresRequest bool              `json:"requires_request,omitempty" yaml:"requires_request,omitempty"`
	Cluster         string            `json:"cluster,omitempty" yaml:"cluster,omitempty"`
}

// AllLabels returns merged static and dynamic labels (dynamic labels override static if duplicated).
func (n NodeInfo) AllLabels() map[string]string {
	if len(n.Labels) == 0 && len(n.DynamicLabels) == 0 {
		return nil
	}
	merged := make(map[string]string, len(n.Labels)+len(n.DynamicLabels))
	for k, v := range n.Labels {
		merged[k] = v
	}
	for k, v := range n.DynamicLabels {
		merged[k] = v
	}
	return merged
}

// ListNodesOptions configures proto.AuthService/ListUnifiedResources for kind "node" (spec §5.3).
type ListNodesOptions struct {
	Labels              map[string]string
	SearchKeywords      []string
	PredicateExpression string
	IncludeLogins       bool
	IncludeRequestable  bool
	Limit               int32 // page size (defaults to 1000; halves on ResourceExhausted)
}

// ListNodes queries /proto.AuthService/ListUnifiedResources for kind "node",
// paginating through all pages with StartKey/NextKey and deduplicating by node UUID.
func (c *AuthGRPCClient) ListNodes(ctx context.Context, opts ListNodesOptions) ([]NodeInfo, error) {
	limit := opts.Limit
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}

	var all []NodeInfo
	seen := make(map[string]bool)
	startKey := ""

	for {
		var req pbEncoder
		req.appendString(1, "node") // Kinds = field 1
		req.appendInt32(2, limit)   // Limit = field 2
		req.appendString(3, startKey)

		// Labels = field 4 (map<string,string> wire encoding: repeated message {key=1, val=2})
		if len(opts.Labels) > 0 {
			keys := make([]string, 0, len(opts.Labels))
			for k := range opts.Labels {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				var entry pbEncoder
				entry.appendString(1, k)
				entry.appendString(2, opts.Labels[k])
				req.appendMessage(4, entry.buf)
			}
		}

		req.appendString(5, opts.PredicateExpression)
		for _, kw := range opts.SearchKeywords {
			if kw = strings.TrimSpace(kw); kw != "" {
				req.appendString(6, kw)
			}
		}

		// SortBy = field 7: sort by hostname/name ascending
		var sortBy pbEncoder
		sortBy.appendString(2, "name")
		req.appendMessage(7, sortBy.buf)

		req.appendBool(12, opts.IncludeLogins)
		req.appendBool(14, opts.IncludeRequestable)

		raw, err := c.invokeUnary(ctx, "/proto.AuthService/ListUnifiedResources", req.buf)
		if err != nil {
			// Spec §5.3: halve limit on ResourceExhausted (code 8) and retry page.
			if ge, ok := err.(*GRPCError); ok && ge.Code == 8 && limit > 10 {
				limit /= 2
				continue
			}
			return nil, err
		}

		pageNodes, nextKey, err := decodeListUnifiedNodesResponse(raw, c.clusterName)
		if err != nil {
			return nil, err
		}
		for _, n := range pageNodes {
			key := n.UUID
			if key == "" {
				key = n.Hostname + "|" + n.Addr
			}
			if !seen[key] {
				seen[key] = true
				all = append(all, n)
			}
		}

		if nextKey == "" {
			break
		}
		startKey = nextKey
	}

	sort.Slice(all, func(i, j int) bool {
		hi := strings.ToLower(all[i].Hostname)
		hj := strings.ToLower(all[j].Hostname)
		if hi != hj {
			return hi < hj
		}
		return all[i].UUID < all[j].UUID
	})

	return all, nil
}

func decodeListUnifiedNodesResponse(data []byte, cluster string) ([]NodeInfo, string, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return nil, "", fmt.Errorf("decode ListUnifiedResourcesResponse: %w", err)
	}
	var nodes []NodeInfo
	var nextKey string
	for _, f := range fields {
		switch f.Num {
		case 1: // Resources (PaginatedResource)
			node, ok, err := decodePaginatedNode(f.Bytes, cluster)
			if err != nil {
				return nil, "", err
			}
			if ok {
				nodes = append(nodes, node)
			}
		case 2: // NextKey
			nextKey = string(f.Bytes)
		}
	}
	return nodes, nextKey, nil
}

func decodePaginatedNode(data []byte, cluster string) (NodeInfo, bool, error) {
	fields, err := decodePBFields(data)
	if err != nil {
		return NodeInfo{}, false, err
	}
	var node NodeInfo
	node.Cluster = cluster
	hasNode := false

	for _, f := range fields {
		switch f.Num {
		case 3: // Node (types.ServerV2)
			hasNode = true
			if err := decodeServerV2(f.Bytes, &node); err != nil {
				return NodeInfo{}, false, err
			}
		case 13: // Logins
			node.Logins = append(node.Logins, string(f.Bytes))
		case 14: // RequiresRequest
			node.RequiresRequest = f.Varint != 0
		}
	}
	return node, hasNode, nil
}

func decodeServerV2(data []byte, out *NodeInfo) error {
	fields, err := decodePBFields(data)
	if err != nil {
		return err
	}
	for _, f := range fields {
		switch f.Num {
		case 4: // Metadata { Name=1, Labels=5 map<string,string> }
			mfields, err := decodePBFields(f.Bytes)
			if err != nil {
				return err
			}
			for _, mf := range mfields {
				switch mf.Num {
				case 1:
					out.UUID = string(mf.Bytes)
				case 5:
					k, v := decodePBMapStringString(mf.Bytes)
					if k != "" {
						if out.Labels == nil {
							out.Labels = make(map[string]string)
						}
						out.Labels[k] = v
					}
				}
			}
		case 5: // Spec (ServerSpecV2: Addr=1, Hostname=3, CmdLabels=4, UseTunnel=6, Version=7, public_addrs=13)
			sfields, err := decodePBFields(f.Bytes)
			if err != nil {
				return err
			}
			for _, sf := range sfields {
				switch sf.Num {
				case 1:
					out.Addr = string(sf.Bytes)
				case 3:
					out.Hostname = string(sf.Bytes)
				case 4: // CmdLabels map<string, CommandLabelV2{Result=3}>
					k, res := decodePBCmdLabelEntry(sf.Bytes)
					if k != "" {
						if out.DynamicLabels == nil {
							out.DynamicLabels = make(map[string]string)
						}
						out.DynamicLabels[k] = res
					}
				case 6:
					out.UseTunnel = sf.Varint != 0
				case 7:
					out.Version = string(sf.Bytes)
				case 13:
					out.PublicAddrs = append(out.PublicAddrs, string(sf.Bytes))
				}
			}
		}
	}
	if out.Hostname == "" {
		out.Hostname = out.UUID
	}
	return nil
}

func decodePBMapStringString(data []byte) (string, string) {
	fields, err := decodePBFields(data)
	if err != nil {
		return "", ""
	}
	var k, v string
	for _, f := range fields {
		switch f.Num {
		case 1:
			k = string(f.Bytes)
		case 2:
			v = string(f.Bytes)
		}
	}
	return k, v
}

func decodePBCmdLabelEntry(data []byte) (string, string) {
	fields, err := decodePBFields(data)
	if err != nil {
		return "", ""
	}
	var k, result string
	for _, f := range fields {
		switch f.Num {
		case 1:
			k = string(f.Bytes)
		case 2: // CommandLabelV2 { Period=1, Command=2, Result=3 }
			if cf, err := decodePBFields(f.Bytes); err == nil {
				for _, sub := range cf {
					if sub.Num == 3 {
						result = string(sub.Bytes)
					}
				}
			}
		}
	}
	return k, result
}
