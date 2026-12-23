package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// Spec §7.1: cap error body reads at 4 KiB.
	maxErrorResponseBodyBytes = 4096
	// Spec §7.3: default HTTP IO/idle timeouts = 30s.
	defaultIOTimeout   = 30 * time.Second
	defaultIdleTimeout = 30 * time.Second
)

// WebClient talks to a Teleport Proxy's HTTPS WebAPI using Web Certificate mode (spec §2.1).
type WebClient struct {
	Proxy      *ProxyAddress
	HTTPClient *http.Client
	Insecure   bool
	Debugf     func(format string, args ...any)
}

// WebClientOptions configures a WebClient.
type WebClientOptions struct {
	Proxy    *ProxyAddress
	Insecure bool
	Timeout  time.Duration
	Debugf   func(format string, args ...any)
}

// NewWebClient creates a WebClient with fail-closed TLS 1.2+ configuration.
func NewWebClient(opts WebClientOptions) *WebClient {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultIOTimeout
	}

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		ServerName:             opts.Proxy.Host,
		InsecureSkipVerify:     opts.Insecure, // Only true when explicitly requested via --insecure
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       defaultIdleTimeout,
		ForceAttemptHTTP2:     true,
	}

	return &WebClient{
		Proxy: opts.Proxy,
		HTTPClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
		Insecure: opts.Insecure,
		Debugf:   opts.Debugf,
	}
}

func (c *WebClient) debug(format string, args ...any) {
	if c.Debugf != nil {
		c.Debugf(format, args...)
	}
}

func (c *WebClient) baseURL() string {
	return "https://" + c.Proxy.WebAddr
}

// Ping queries GET /webapi/ping (or /webapi/ping/<connector> if connector is non-empty).
// Enforces v1 requirement: fails closed if tls_routing_enabled is false (spec §1, §2).
func (c *WebClient) Ping(ctx context.Context, connector string) (*PingResponse, error) {
	endpoint := c.baseURL() + "/webapi/ping"
	if connector != "" {
		endpoint += "/" + url.PathEscape(connector)
	}
	c.debug("GET %s", endpoint)

	var resp PingResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return nil, err
	}

	if !resp.Proxy.TLSRoutingEnabled {
		return &resp, fmt.Errorf("cluster %q does not have TLS routing enabled (proxy_listener_mode: multiplex is required)", resp.ClusterName)
	}

	return &resp, nil
}

// MOTD fetches GET /webapi/motd.
func (c *WebClient) MOTD(ctx context.Context) (string, error) {
	endpoint := c.baseURL() + "/webapi/motd"
	c.debug("GET %s", endpoint)

	var resp MOTDResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return "", err
	}
	return resp.Text, nil
}

func (c *WebClient) doJSON(ctx context.Context, method, endpoint string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return parseErrorResponse(resp)
	}

	// Cap normal JSON responses generously (4 MiB) to avoid unbounded reads.
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if respOut != nil {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return fmt.Errorf("decode response from %s: %w", endpoint, err)
		}
	}
	return nil
}

type teleportErrorEnvelope struct {
	Error struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseErrorResponse(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorResponseBodyBytes))
	trimmed := strings.TrimSpace(string(body))

	// Do not treat HTML responses from fronting load balancers as Teleport errors (spec §7.1).
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") {
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("unexpected HTML response (%s) — check proxy address or load balancer", http.StatusText(resp.StatusCode)),
			IsHTML:     true,
		}
	}

	var env teleportErrorEnvelope
	if json.Unmarshal(body, &env) == nil && env.Error.Message != "" {
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    env.Error.Message,
		}
	}

	msg := trimmed
	if len(msg) > 256 {
		msg = msg[:256] + "..."
	}
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}
