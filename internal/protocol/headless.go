package protocol

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const (
	// Spec §3.6: Headless login blocks up to 180s; add small margin for HTTP client timeout.
	HeadlessLoginTimeout     = 180 * time.Second
	headlessHTTPClientMargin = 10 * time.Second
)

// HeadlessLoginRequest matches client.HeadlessLoginReq for POST /webapi/headless/login (spec §3.6).
// Note: RouteToCluster and KubernetesCluster have no JSON tags in Teleport (quirks §3, §9).
type HeadlessLoginRequest struct {
	User              string        `json:"user"`
	HeadlessID        string        `json:"headless_id"`
	SSHPubKey         []byte        `json:"ssh_pub_key"`
	TLSPubKey         []byte        `json:"tls_pub_key"`
	TTL               time.Duration `json:"ttl"`
	Compatibility     string        `json:"compatibility,omitempty"`
	RouteToCluster    string        `json:"RouteToCluster,omitempty"`
	KubernetesCluster string        `json:"KubernetesCluster,omitempty"`
}

// DeriveHeadlessID computes the exact deterministic headless authentication UUID from the
// submitted OpenSSH authorized_keys public-key bytes (spec §3.6, quirks §9):
//
//	uuid.NewHash(sha256.New(), uuid.Nil, sshPublicKey, 5)
//
// i.e., SHA-256 over (16 zero bytes || sshPublicKey), first 16 bytes with version 5
// and RFC 4122 variant bits set.
func DeriveHeadlessID(sshPublicKey []byte) string {
	h := sha256.New()
	var nilNamespace [16]byte
	h.Write(nilNamespace[:])
	h.Write(sshPublicKey)
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// HeadlessApprovalURL returns the Teleport Web UI approval URL for a headless request (spec §3.6).
func HeadlessApprovalURL(proxy *ProxyAddress, headlessID string) string {
	return fmt.Sprintf("%s/web/headless/%s", ProxyOrigin(proxy), url.PathEscape(headlessID))
}

// HeadlessLogin calls POST /webapi/headless/login and blocks until approval, denial, or expiry (up to 180s).
// Never retries automatically on failure (spec §3.6, quirks §9).
func (c *WebClient) HeadlessLogin(ctx context.Context, req HeadlessLoginRequest) (*CLILoginResponse, error) {
	endpoint := c.baseURL() + "/webapi/headless/login"
	c.debug("POST %s (user=%q, headless_id=%q, cluster=%q)", endpoint, req.User, req.HeadlessID, req.RouteToCluster)

	// Use a dedicated HTTP client copy with timeout >= 180s so the blocking approval wait
	// does not trip the default 30s WebAPI IO timeout (spec §3.6).
	longTimeout := HeadlessLoginTimeout + headlessHTTPClientMargin
	longClient := &WebClient{
		Proxy:    c.Proxy,
		Insecure: c.Insecure,
		Debugf:   c.Debugf,
		HTTPClient: &http.Client{
			Transport: cloneTransportWithResponseTimeout(c.HTTPClient.Transport, longTimeout),
			Timeout:   longTimeout,
		},
	}

	var resp CLILoginResponse
	if err := longClient.doJSON(ctx, http.MethodPost, endpoint, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func cloneTransportWithResponseTimeout(rt http.RoundTripper, timeout time.Duration) http.RoundTripper {
	if tr, ok := rt.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.ResponseHeaderTimeout = timeout
		return cloned
	}
	return rt
}

// ZeroBytes overwrites sensitive in-memory key/cert slices before releasing them (spec §3.6).
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
