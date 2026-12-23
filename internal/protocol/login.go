package protocol

import (
	"context"
	"net/http"
)

// BeginLocalMFA calls POST /webapi/mfa/login/begin with username + password (spec §3.1 step 2).
// Never logs password.
func (c *WebClient) BeginLocalMFA(ctx context.Context, user, password string) (*MFAAuthenticateChallenge, error) {
	return c.BeginLocalMFAReq(ctx, MFAChallengeRequest{
		User: user,
		Pass: password,
	})
}

// BeginLocalMFAReq calls POST /webapi/mfa/login/begin for local MFA, browser MFA, or passwordless login
// (spec §3.1, §3.3, §3.4, §3.5). Never logs password or callback secret.
func (c *WebClient) BeginLocalMFAReq(ctx context.Context, req MFAChallengeRequest) (*MFAAuthenticateChallenge, error) {
	endpoint := c.baseURL() + "/webapi/mfa/login/begin"
	c.debug("POST %s (user=%q, passwordless=%v, browser_mfa=%v)", endpoint, req.User, req.Passwordless, req.BrowserMFATSHRedirectURL != "")

	var resp MFAAuthenticateChallenge
	if err := c.doJSON(ctx, http.MethodPost, endpoint, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FinishLocalLogin calls POST /webapi/mfa/login/finish (spec §3.1, §3.3, §3.4, §3.5).
// Never logs password, TOTP code, or assertion secret material.
func (c *WebClient) FinishLocalLogin(ctx context.Context, req AuthenticateSSHUserRequest) (*CLILoginResponse, error) {
	endpoint := c.baseURL() + "/webapi/mfa/login/finish"
	c.debug("POST %s (user=%q, ttl=%s, compat=%q, cluster=%q, webauthn=%v, browser=%v)",
		endpoint, req.User, req.TTL, req.Compatibility, req.RouteToCluster,
		req.WebAuthnChallengeResponse != nil, req.BrowserResponse != nil)

	var resp CLILoginResponse
	if err := c.doJSON(ctx, http.MethodPost, endpoint, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
