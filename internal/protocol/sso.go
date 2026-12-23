package protocol

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// Spec §3.2 step 4: default SSO callback timeout = 180s.
	SSOCallbackTimeout = 180 * time.Second
)

// SSOLoginOptions configures an SSO browser login ceremony (spec §3.2).
type SSOLoginOptions struct {
	Protocol          string // "oidc", "saml", or "github"
	ConnectorID       string
	Keys              *KeyPair
	TTL               time.Duration
	Compatibility     string
	RouteToCluster    string
	KubernetesCluster string
	ClientVersion     string
	BindAddr          string // optional host:port override (must be loopback by default)
	CallbackOverride  string // optional base host:port override (must be used with BindAddr)
	OnAuthURL         func(loginURL string)
}

// LoginSSO executes the Teleport SSO browser flow (spec §3.2):
//  1. Starts a one-time loopback HTTP server with a random 32-byte AES-GCM key.
//  2. Calls POST /webapi/{oidc,saml,github}/login/console.
//  3. Emits the clickable URL (direct redirect_url or local auto-submit post_form).
//  4. Waits up to 180s for /callback, decrypts the AES-GCM CLILoginResponse, and closes immediately.
func (c *WebClient) LoginSSO(ctx context.Context, opts SSOLoginOptions) (*CLILoginResponse, error) {
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	switch proto {
	case "oidc", "saml", "github":
	default:
		return nil, fmt.Errorf("unsupported SSO protocol %q (expected oidc, saml, or github)", opts.Protocol)
	}

	if opts.CallbackOverride != "" && opts.BindAddr == "" {
		return nil, fmt.Errorf("--callback must be used together with --bind-addr")
	}

	// 1. One-time 32-byte random AES-256-GCM key.
	secretKey := make([]byte, 32)
	if _, err := rand.Read(secretKey); err != nil {
		return nil, fmt.Errorf("generate SSO callback secret: %w", err)
	}
	secretHex := hex.EncodeToString(secretKey)

	// Optional PKCE verifier for OIDC (base64url 32 random bytes).
	var pkceVerifier string
	if proto == "oidc" {
		v := make([]byte, 32)
		if _, err := rand.Read(v); err != nil {
			return nil, fmt.Errorf("generate PKCE verifier: %w", err)
		}
		// Keep verifier URL-safe; server handles challenge derivation if supported.
		h := sha256.Sum256(v)
		pkceVerifier = base64.RawURLEncoding.EncodeToString(h[:])
	}

	// 2. Bind loopback listener only (spec §2, §3.2).
	listenAddr := "127.0.0.1:0"
	if opts.BindAddr != "" {
		host, _, err := net.SplitHostPort(opts.BindAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid --bind-addr %q: %w", opts.BindAddr, err)
		}
		if !isLoopbackHost(host) {
			return nil, fmt.Errorf("refusing to bind SSO callback to non-loopback address %q", opts.BindAddr)
		}
		listenAddr = opts.BindAddr
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("start local SSO callback listener on %s: %w", listenAddr, err)
	}
	defer ln.Close()

	callbackHostPort := ln.Addr().String()
	if opts.CallbackOverride != "" {
		callbackHostPort = strings.TrimPrefix(strings.TrimPrefix(opts.CallbackOverride, "http://"), "https://")
	}

	callbackURL := fmt.Sprintf("http://%s/callback?secret_key=%s", callbackHostPort, secretHex)
	if err := ValidateClientRedirect(callbackURL); err != nil {
		return nil, fmt.Errorf("invalid SSO callback URL: %w", err)
	}

	type cbResult struct {
		resp *CLILoginResponse
		err  error
	}
	resultCh := make(chan cbResult, 1)
	var once sync.Once
	deliver := func(res cbResult) {
		once.Do(func() {
			resultCh <- res
		})
	}

	var postFormHTML []byte
	var postFormMu sync.RWMutex

	mux := http.NewServeMux()
	mux.HandleFunc("/submit", func(w http.ResponseWriter, r *http.Request) {
		postFormMu.RLock()
		html := postFormHTML
		postFormMu.RUnlock()
		if len(html) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(html)
	})

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errMsg := q.Get("err"); errMsg != "" {
			http.Redirect(w, r, c.baseURL()+"/web/msg/error/login", http.StatusFound)
			deliver(cbResult{err: fmt.Errorf("SSO login rejected by server: %s", errMsg)})
			return
		}

		rawResp := q.Get("response")
		if rawResp == "" {
			http.Redirect(w, r, c.baseURL()+"/web/msg/error/login", http.StatusFound)
			deliver(cbResult{err: fmt.Errorf("SSO callback missing encrypted response")})
			return
		}

		cliResp, decErr := OpenSealedLoginResponse([]byte(rawResp), secretKey)
		if decErr != nil {
			http.Redirect(w, r, c.baseURL()+"/web/msg/error/login", http.StatusFound)
			deliver(cbResult{err: fmt.Errorf("decrypt SSO callback response: %w", decErr)})
			return
		}

		http.Redirect(w, r, c.baseURL()+"/web/msg/info/login_success", http.StatusFound)
		deliver(cbResult{resp: cliResp})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	// 3. Initiate console SSO request on Proxy.
	endpoint := fmt.Sprintf("%s/webapi/%s/login/console", c.baseURL(), proto)
	c.debug("POST %s (connector=%q)", endpoint, opts.ConnectorID)

	consoleReq := SSOLoginConsoleRequest{
		RedirectURL:       callbackURL,
		SSHPubKey:         opts.Keys.SSHPublicKeyAuth,
		TLSPubKey:         opts.Keys.TLSPublicKeyPEM,
		CertTTL:           opts.TTL,
		ConnectorID:       opts.ConnectorID,
		Compatibility:     opts.Compatibility,
		ClientVersion:     opts.ClientVersion,
		RouteToCluster:    opts.RouteToCluster,
		KubernetesCluster: opts.KubernetesCluster,
		PKCEVerifier:      pkceVerifier,
	}

	var consoleResp SSOLoginConsoleResponse
	if err := c.doJSON(ctx, http.MethodPost, endpoint, consoleReq, &consoleResp); err != nil {
		return nil, err
	}

	authURL := consoleResp.RedirectURL
	if len(consoleResp.PostForm) > 0 {
		postFormMu.Lock()
		postFormHTML = consoleResp.PostForm
		postFormMu.Unlock()
		authURL = fmt.Sprintf("http://%s/submit", callbackHostPort)
	}
	if authURL == "" {
		return nil, fmt.Errorf("server returned empty SSO redirect URL")
	}

	if opts.OnAuthURL != nil {
		opts.OnAuthURL(authURL)
	}

	// 4. Wait up to 180s for callback or context cancellation.
	timer := time.NewTimer(SSOCallbackTimeout)
	defer timer.Stop()

	select {
	case res := <-resultCh:
		return res.resp, res.err
	case <-timer.C:
		return nil, fmt.Errorf("SSO login timed out after %s waiting for browser callback", SSOCallbackTimeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ValidateClientRedirect validates callback URL rules per spec §3.2 step 5:
//   - path must be /callback
//   - scheme http with loopback host (localhost, 127.0.0.1, ::1)
//   - query must contain exactly one secret_key
//   - no fragments, userinfo, or opaque URLs
func ValidateClientRedirect(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("callback URL must not contain userinfo, fragment, or opaque parts")
	}
	if u.Scheme != "http" {
		return fmt.Errorf("local callback URL must use http scheme, got %q", u.Scheme)
	}
	if u.Path != "/callback" {
		return fmt.Errorf("callback URL path must be /callback, got %q", u.Path)
	}
	if !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("callback URL host %q must be a loopback address", u.Hostname())
	}
	keys := u.Query()["secret_key"]
	if len(keys) != 1 || keys[0] == "" {
		return fmt.Errorf("callback URL must contain exactly one secret_key query parameter")
	}
	return nil
}

// OpenSealedLoginResponse decrypts a Teleport AES-GCM sealed SSO callback response (spec §3.2 step 3).
func OpenSealedLoginResponse(sealedJSON, key []byte) (*CLILoginResponse, error) {
	var sealed SealedResponse
	if err := json.Unmarshal(sealedJSON, &sealed); err != nil {
		return nil, fmt.Errorf("parse sealed payload: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed.Nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid AES-GCM nonce length %d", len(sealed.Nonce))
	}
	plaintext, err := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}
	var resp CLILoginResponse
	if err := json.Unmarshal(plaintext, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal decrypted login response: %w", err)
	}
	return &resp, nil
}

// SealLoginResponse encrypts a CLILoginResponse using AES-GCM (matching server format, useful in tests).
func SealLoginResponse(resp *CLILoginResponse, key []byte) ([]byte, error) {
	plain, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	return json.Marshal(SealedResponse{Ciphertext: ct, Nonce: nonce})
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
