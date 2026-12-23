package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyOrigin(t *testing.T) {
	p443, _ := ParseProxyAddress("teleport.example.com")
	if got := ProxyOrigin(p443); got != "https://teleport.example.com" {
		t.Fatalf("ProxyOrigin(:443) = %q, want https://teleport.example.com", got)
	}
	p3080, _ := ParseProxyAddress("localhost:3080")
	if got := ProxyOrigin(p3080); got != "https://localhost:3080" {
		t.Fatalf("ProxyOrigin(:3080) = %q, want https://localhost:3080", got)
	}
}

func TestWebAuthnFixturesEncodingSplit(t *testing.T) {
	// Parse real live-captured fixture: standard base64 from server -> unpadded base64url on client.
	fixPath := filepath.Join("..", "..", "client-spec", "fixtures", "mfa_login_begin_webauthn.json")
	raw, err := os.ReadFile(fixPath)
	if err != nil {
		t.Skipf("fixture %s not available: %v", fixPath, err)
	}

	var ch MFAAuthenticateChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		t.Fatalf("unmarshal mfa_login_begin_webauthn.json: %v", err)
	}

	rawChallenge, allowCreds, err := ValidateWebAuthnChallenge(ch.WebauthnChallenge, "localhost", false)
	if err != nil {
		t.Fatalf("ValidateWebAuthnChallenge: %v", err)
	}
	if len(allowCreds) != 1 {
		t.Fatalf("expected 1 allowCredential, got %d", len(allowCreds))
	}

	cdJSON, _, err := BuildWebAuthnClientDataJSON(rawChallenge, "https://localhost:3080")
	if err != nil {
		t.Fatal(err)
	}
	// Verify clientDataJSON matches the exact base64url challenge from mfa_login_finish_webauthn_request.json!
	var cd WebAuthnClientData
	if err := json.Unmarshal(cdJSON, &cd); err != nil {
		t.Fatal(err)
	}
	wantChallengeB64URL := "Gvthz9gR96hR6r658R89PKhLUSe4DtLA-iKwi9YgeJc"
	if cd.Challenge != wantChallengeB64URL {
		t.Fatalf("clientDataJSON.challenge = %q, want %q", cd.Challenge, wantChallengeB64URL)
	}
	if cd.Origin != "https://localhost:3080" || cd.Type != "webauthn.get" {
		t.Fatalf("unexpected clientDataJSON: %+v", cd)
	}

	// Verify encoded assertion response uses unpadded base64url for id/rawId/clientDataJSON.
	resp := EncodeWebAuthnAssertionResponse(allowCreds[0], cdJSON, []byte("authdata"), []byte("sig"), nil)
	if resp.ID != "VIlQkAcpl2OWmyXxOKOy7g" || resp.RawID != "VIlQkAcpl2OWmyXxOKOy7g" {
		t.Fatalf("unexpected id/rawId: %+v", resp)
	}
	if strings.Contains(resp.Response.ClientDataJSON, "=") {
		t.Fatalf("clientDataJSON must be unpadded base64url: %q", resp.Response.ClientDataJSON)
	}
}

func TestPasswordlessChallengeValidation(t *testing.T) {
	// Valid passwordless challenge (userVerification: required, no allowCredentials).
	valid := &WebAuthnCredentialAssertion{
		PublicKey: WebAuthnPublicKeyRequestOptions{
			Challenge:        base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
			RPID:             "localhost",
			UserVerification: "required",
		},
	}
	if _, _, err := ValidateWebAuthnChallenge(valid, "localhost", true); err != nil {
		t.Fatalf("valid passwordless challenge rejected: %v", err)
	}

	// Spec §3.4: MUST reject passwordless challenge with userVerification == "discouraged".
	badUV := &WebAuthnCredentialAssertion{
		PublicKey: WebAuthnPublicKeyRequestOptions{
			Challenge:        base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
			RPID:             "localhost",
			UserVerification: "discouraged",
		},
	}
	if _, _, err := ValidateWebAuthnChallenge(badUV, "localhost", true); err == nil {
		t.Fatal("expected passwordless challenge with userVerification=discouraged to fail")
	}

	// Spec §3.3: MUST reject rpId mismatch.
	if _, _, err := ValidateWebAuthnChallenge(valid, "evil.example.com", true); err == nil {
		t.Fatal("expected rpId mismatch to fail")
	}
}

func TestBrowserMFAListenerCallbackEndToEnd(t *testing.T) {
	proxy, _ := ParseProxyAddress("localhost:3080")
	listener, err := StartBrowserMFAListener(proxy, "", "")
	if err != nil {
		t.Fatalf("StartBrowserMFAListener: %v", err)
	}
	defer listener.Close()

	reqID := "abde5f27-e930-4587-ad89-fa62e47e4f33"
	if got := listener.BrowserURL(reqID); got != "https://localhost:3080/web/mfa/browser/"+reqID {
		t.Fatalf("unexpected BrowserURL: %q", got)
	}

	// Simulate Teleport Proxy redirecting browser to our loopback callback with sealed CLILoginResponse.
	go func() {
		u, _ := url.Parse(listener.RedirectURL())
		secretHex := u.Query().Get("secret_key")
		key := make([]byte, 32)
		for i := 0; i < 32; i++ {
			var b byte
			_, _ = fmtSscanfHex(secretHex[i*2:i*2+2], &b)
			key[i] = b
		}
		sealed, err := SealLoginResponse(&CLILoginResponse{
			BrowserMFAWebAuthnResponse: &WebAuthnAssertionResponse{
				ID:    "VIlQkAcpl2OWmyXxOKOy7g",
				RawID: "VIlQkAcpl2OWmyXxOKOy7g",
				Type:  "public-key",
				Response: WebAuthnAuthenticatorAssertion{
					ClientDataJSON:    "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
					AuthenticatorData: "SZYN5Yg",
					Signature:         "MEUCIBWt",
				},
			},
		}, key)
		if err != nil {
			return
		}
		q := u.Query()
		q.Set("response", string(sealed))
		u.RawQuery = q.Encode()

		noFollow := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := noFollow.Get(u.String())
		if err == nil {
			resp.Body.Close()
		}
	}()

	got, err := listener.Wait(context.Background(), reqID)
	if err != nil {
		t.Fatalf("listener.Wait failed: %v", err)
	}
	if got.RequestID != reqID || got.WebAuthnResponse == nil || got.WebAuthnResponse.ID != "VIlQkAcpl2OWmyXxOKOy7g" {
		t.Fatalf("unexpected BrowserMFAResponse: %+v", got)
	}
}
