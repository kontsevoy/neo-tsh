package protocol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// BrowserMFAListener manages the one-time loopback callback server for Teleport Browser MFA (spec §3.5).
type BrowserMFAListener struct {
	proxy       *ProxyAddress
	secretKey   []byte
	redirectURL string
	ln          net.Listener
	srv         *http.Server
	resultCh    chan browserMFACallbackResult
	closeOnce   sync.Once
}

type browserMFACallbackResult struct {
	assertion *WebAuthnAssertionResponse
	err       error
}

// StartBrowserMFAListener binds a loopback HTTP server on /callback with a one-time 32-byte AES-GCM key.
// Pass listener.RedirectURL() as browser_mfa_tsh_redirect_url in POST /webapi/mfa/login/begin.
func StartBrowserMFAListener(proxy *ProxyAddress, bindAddr, callbackOverride string) (*BrowserMFAListener, error) {
	if callbackOverride != "" && bindAddr == "" {
		return nil, fmt.Errorf("--callback must be used together with --bind-addr")
	}

	secretKey := make([]byte, 32)
	if _, err := rand.Read(secretKey); err != nil {
		return nil, fmt.Errorf("generate browser MFA secret: %w", err)
	}
	secretHex := hex.EncodeToString(secretKey)

	listenAddr := "127.0.0.1:0"
	if bindAddr != "" {
		host, _, err := net.SplitHostPort(bindAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid --bind-addr %q: %w", bindAddr, err)
		}
		if !isLoopbackHost(host) {
			return nil, fmt.Errorf("refusing to bind browser MFA callback to non-loopback address %q", bindAddr)
		}
		listenAddr = bindAddr
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("start local browser MFA callback listener on %s: %w", listenAddr, err)
	}

	cbHostPort := ln.Addr().String()
	if callbackOverride != "" {
		cbHostPort = strings.TrimPrefix(strings.TrimPrefix(callbackOverride, "http://"), "https://")
	}

	redirectURL := fmt.Sprintf("http://%s/callback?secret_key=%s", cbHostPort, secretHex)
	if err := ValidateClientRedirect(redirectURL); err != nil {
		ln.Close()
		return nil, fmt.Errorf("invalid browser MFA callback URL: %w", err)
	}

	l := &BrowserMFAListener{
		proxy:       proxy,
		secretKey:   secretKey,
		redirectURL: redirectURL,
		ln:          ln,
		resultCh:    make(chan browserMFACallbackResult, 1),
	}

	var deliverOnce sync.Once
	deliver := func(res browserMFACallbackResult) {
		deliverOnce.Do(func() {
			l.resultCh <- res
		})
	}

	baseProxyURL := "https://" + proxy.WebAddr
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errMsg := q.Get("err"); errMsg != "" {
			http.Redirect(w, r, baseProxyURL+"/web/msg/error/login", http.StatusFound)
			deliver(browserMFACallbackResult{err: fmt.Errorf("browser MFA rejected: %s", errMsg)})
			return
		}
		rawResp := q.Get("response")
		if rawResp == "" {
			http.Redirect(w, r, baseProxyURL+"/web/msg/error/login", http.StatusFound)
			deliver(browserMFACallbackResult{err: fmt.Errorf("browser MFA callback missing encrypted response")})
			return
		}

		cliResp, err := OpenSealedLoginResponse([]byte(rawResp), l.secretKey)
		if err != nil {
			http.Redirect(w, r, baseProxyURL+"/web/msg/error/login", http.StatusFound)
			deliver(browserMFACallbackResult{err: fmt.Errorf("decrypt browser MFA response: %w", err)})
			return
		}
		if cliResp.BrowserMFAWebAuthnResponse == nil {
			http.Redirect(w, r, baseProxyURL+"/web/msg/error/login", http.StatusFound)
			deliver(browserMFACallbackResult{err: fmt.Errorf("browser MFA callback did not include browser_mfa_webauthn_response")})
			return
		}

		http.Redirect(w, r, baseProxyURL+"/web/msg/info/login_success", http.StatusFound)
		deliver(browserMFACallbackResult{assertion: cliResp.BrowserMFAWebAuthnResponse})
	})

	l.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = l.srv.Serve(ln)
	}()

	return l, nil
}

// RedirectURL returns the loopback callback URL to include in POST /webapi/mfa/login/begin.
func (l *BrowserMFAListener) RedirectURL() string {
	return l.redirectURL
}

// BrowserURL returns the Teleport Proxy Web UI URL the user must open to complete Browser MFA (spec §3.5 step 3).
func (l *BrowserMFAListener) BrowserURL(requestID string) string {
	return fmt.Sprintf("%s/web/mfa/browser/%s", ProxyOrigin(l.proxy), url.PathEscape(requestID))
}

// Wait blocks until the browser completes the MFA ceremony (up to 180s) or ctx is cancelled,
// then shuts down the loopback listener immediately.
func (l *BrowserMFAListener) Wait(ctx context.Context, requestID string) (*BrowserMFAResponse, error) {
	defer l.Close()

	timer := time.NewTimer(SSOCallbackTimeout)
	defer timer.Stop()

	select {
	case res := <-l.resultCh:
		if res.err != nil {
			return nil, res.err
		}
		return &BrowserMFAResponse{
			RequestID:        requestID,
			WebAuthnResponse: res.assertion,
		}, nil
	case <-timer.C:
		return nil, fmt.Errorf("browser MFA timed out after %s waiting for callback", SSOCallbackTimeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close shuts down the loopback HTTP server immediately.
func (l *BrowserMFAListener) Close() {
	l.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = l.srv.Shutdown(ctx)
		_ = l.ln.Close()
	})
}
