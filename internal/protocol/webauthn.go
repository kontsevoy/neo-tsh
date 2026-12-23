package protocol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"neo-tsh/internal/fido2"
)

// ProxyOrigin computes the WebAuthn origin URL ("https://<proxy>") expected by Teleport (spec §3.3).
// Standard port 443 is omitted; non-default ports (e.g. :3080) are preserved.
func ProxyOrigin(proxy *ProxyAddress) string {
	if proxy == nil {
		return ""
	}
	if proxy.WebPort == "" || proxy.WebPort == "443" {
		if strings.Contains(proxy.Host, ":") {
			return "https://[" + proxy.Host + "]"
		}
		return "https://" + proxy.Host
	}
	return "https://" + net.JoinHostPort(proxy.Host, proxy.WebPort)
}

// WebAuthnClientData matches W3C WebAuthn CollectedClientData JSON (spec §3.3 step 2).
type WebAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// SolveWebAuthnOptions configures solving a Teleport WebAuthn challenge via pure-Go CTAP2.
type SolveWebAuthnOptions struct {
	Proxy         *ProxyAddress
	ExpectedRPID  string // from ping.Auth.Webauthn.RPID (verified if non-empty)
	Passwordless  bool
	Challenge     *WebAuthnCredentialAssertion
	OnDeviceReady func(deviceName string)
	OnTouchPrompt func(deviceName string)
	PromptPIN     func(deviceName string, retries int) (string, error)
	SelectAccount func(accounts []fido2.AssertionResult) (int, error)
}

// ValidateWebAuthnChallenge validates server WebAuthn challenge invariants before touching a hardware key
// (spec §3.3 step 2, §3.4 step 1).
func ValidateWebAuthnChallenge(ch *WebAuthnCredentialAssertion, expectedRPID string, passwordless bool) ([]byte, [][]byte, error) {
	if ch == nil {
		return nil, nil, fmt.Errorf("server returned empty webauthn_challenge")
	}
	pk := ch.PublicKey
	if pk.RPID == "" {
		return nil, nil, fmt.Errorf("webauthn_challenge missing rpId")
	}
	if expectedRPID != "" && pk.RPID != expectedRPID {
		return nil, nil, fmt.Errorf("webauthn_challenge rpId %q does not match cluster rp_id %q", pk.RPID, expectedRPID)
	}
	if pk.Challenge == "" {
		return nil, nil, fmt.Errorf("webauthn_challenge missing challenge bytes")
	}
	if passwordless && strings.EqualFold(pk.UserVerification, "discouraged") {
		return nil, nil, fmt.Errorf("refusing passwordless WebAuthn challenge with userVerification=discouraged")
	}

	rawChallenge, err := decodeServerWebAuthnBytes(pk.Challenge)
	if err != nil || len(rawChallenge) == 0 {
		return nil, nil, fmt.Errorf("decode webauthn challenge: %w", err)
	}

	allowCreds := make([][]byte, 0, len(pk.AllowCredentials))
	for _, cred := range pk.AllowCredentials {
		id, err := decodeServerWebAuthnBytes(cred.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("decode allowCredentials id: %w", err)
		}
		allowCreds = append(allowCreds, id)
	}
	return rawChallenge, allowCreds, nil
}

// BuildWebAuthnClientDataJSON constructs the W3C clientDataJSON bytes and SHA-256 hash.
// Per spec §3.3 & quirks §3: clientDataJSON.challenge is ALWAYS unpadded base64url of raw challenge bytes.
func BuildWebAuthnClientDataJSON(rawChallenge []byte, origin string) (clientDataJSON []byte, clientDataHash []byte, err error) {
	cd := WebAuthnClientData{
		Type:        "webauthn.get",
		Challenge:   base64.RawURLEncoding.EncodeToString(rawChallenge),
		Origin:      origin,
		CrossOrigin: false,
	}
	clientDataJSON, err = json.Marshal(cd)
	if err != nil {
		return nil, nil, err
	}
	h := sha256.Sum256(clientDataJSON)
	return clientDataJSON, h[:], nil
}

// EncodeWebAuthnAssertionResponse converts raw authenticator outputs into Teleport's
// unpadded-base64url CredentialAssertionResponse JSON shape (spec §3.3, §3.4, quirks §3).
func EncodeWebAuthnAssertionResponse(credID, clientDataJSON, authData, signature, userHandle []byte) *WebAuthnAssertionResponse {
	idB64 := base64.RawURLEncoding.EncodeToString(credID)
	resp := &WebAuthnAssertionResponse{
		ID:    idB64,
		RawID: idB64,
		Type:  "public-key",
		Response: WebAuthnAuthenticatorAssertion{
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
			Signature:         base64.RawURLEncoding.EncodeToString(signature),
		},
	}
	if len(userHandle) > 0 {
		resp.Response.UserHandle = base64.RawURLEncoding.EncodeToString(userHandle)
	}
	return resp
}

// SolveWebAuthn executes a pure-Go CTAP2 hardware-key WebAuthn assertion ceremony.
func SolveWebAuthn(ctx context.Context, opts SolveWebAuthnOptions) (*WebAuthnAssertionResponse, error) {
	rawChallenge, allowCreds, err := ValidateWebAuthnChallenge(opts.Challenge, opts.ExpectedRPID, opts.Passwordless)
	if err != nil {
		return nil, err
	}

	origin := ProxyOrigin(opts.Proxy)
	clientDataJSON, clientDataHash, err := BuildWebAuthnClientDataJSON(rawChallenge, origin)
	if err != nil {
		return nil, err
	}

	uv := strings.ToLower(strings.TrimSpace(opts.Challenge.PublicKey.UserVerification))
	if opts.Passwordless {
		uv = "required"
	} else if uv == "" {
		uv = "preferred"
	}

	assertion, err := fido2.GetAssertion(ctx, fido2.AssertionRequest{
		RPID:             opts.Challenge.PublicKey.RPID,
		ClientDataHash:   clientDataHash,
		AllowCredentials: allowCreds,
		UserVerification: uv,
		OnDeviceReady:    opts.OnDeviceReady,
		OnTouchPrompt:    opts.OnTouchPrompt,
		PromptPIN:        opts.PromptPIN,
		SelectAccount:    opts.SelectAccount,
	})
	if err != nil {
		return nil, err
	}

	if opts.Passwordless && len(assertion.UserHandle) == 0 {
		return nil, fmt.Errorf("security key returned passwordless assertion without userHandle (is this key registered for passwordless login?)")
	}

	return EncodeWebAuthnAssertionResponse(
		assertion.CredentialID,
		clientDataJSON,
		assertion.AuthData,
		assertion.Signature,
		assertion.UserHandle,
	), nil
}

// decodeServerWebAuthnBytes decodes standard base64 from Teleport server JSON (quirks §3),
// with fallback to RawStdEncoding/RawURLEncoding for resilience.
func decodeServerWebAuthnBytes(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
