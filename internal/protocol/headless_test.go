package protocol

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeriveHeadlessIDGoldenVector(t *testing.T) {
	vecPath := filepath.Join("..", "..", "client-spec", "fixtures", "headless_auth_id_vector.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read golden vector: %v", err)
	}
	var vec struct {
		SSHPublicKey []byte `json:"ssh_public_key"`
		HeadlessID   string `json:"headless_id"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal golden vector: %v", err)
	}

	got := DeriveHeadlessID(vec.SSHPublicKey)
	if got != vec.HeadlessID {
		t.Fatalf("DeriveHeadlessID() = %q, want golden vector %q", got, vec.HeadlessID)
	}
}

func TestHeadlessLoginSuccessAndDenied(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tlsCertPEM, caPEM := makeTestX509Cert(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Minute))
	sshCertBytes, sshCAKey := makeTestSSHCert(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Minute))

	wantID := DeriveHeadlessID(kp.SSHPublicKeyAuth)

	mode := "approve"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/webapi/headless/login" {
			http.NotFound(w, r)
			return
		}
		var req HeadlessLoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.HeadlessID != wantID || req.User != "alice" {
			http.Error(w, "mismatched headless_id or user", 400)
			return
		}
		if mode == "deny" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"headless authentication denied"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(CLILoginResponse{
			Username: "alice",
			Cert:     sshCertBytes,
			TLSCert:  tlsCertPEM,
			HostSigners: []HostSigner{
				{DomainName: "local.teleport.test", TLSCerts: [][]byte{caPEM}, CheckingKeys: [][]byte{sshCAKey}},
			},
		})
	}))
	defer srv.Close()

	addr, _ := ParseProxyAddress(srv.URL)
	client := NewWebClient(WebClientOptions{Proxy: addr, Insecure: true})

	// 1. Approved
	resp, err := client.HeadlessLogin(context.Background(), HeadlessLoginRequest{
		User:          "alice",
		HeadlessID:    wantID,
		SSHPubKey:     kp.SSHPublicKeyAuth,
		TLSPubKey:     kp.TLSPublicKeyPEM,
		Compatibility: "standard",
	})
	if err != nil {
		t.Fatalf("HeadlessLogin approved failed: %v", err)
	}
	validated, err := ValidateLoginResponse(resp, kp, "alice", "local.teleport.test", now)
	if err != nil {
		t.Fatalf("ValidateLoginResponse failed: %v", err)
	}
	if validated.Username != "alice" {
		t.Fatalf("unexpected username %q", validated.Username)
	}

	// 2. Denied (HTTP 403)
	mode = "deny"
	_, err = client.HeadlessLogin(context.Background(), HeadlessLoginRequest{
		User:       "alice",
		HeadlessID: wantID,
		SSHPubKey:  kp.SSHPublicKeyAuth,
		TLSPubKey:  kp.TLSPublicKeyPEM,
	})
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.StatusCode != 403 || !strings.Contains(apiErr.Message, "headless authentication denied") {
		t.Fatalf("expected 403 headless denied error, got %#v", err)
	}
}

func TestHeadlessApprovalURL(t *testing.T) {
	p443, _ := ParseProxyAddress("teleport.example.com")
	if got := HeadlessApprovalURL(p443, "abc-123"); got != "https://teleport.example.com/web/headless/abc-123" {
		t.Fatalf("got %q", got)
	}
	p3080, _ := ParseProxyAddress("localhost:3080")
	if got := HeadlessApprovalURL(p3080, "abc-123"); got != "https://localhost:3080/web/headless/abc-123" {
		t.Fatalf("got %q", got)
	}
}

func TestHeadlessProtoCodec(t *testing.T) {
	// Verify decodeHeadlessAuth decodes HeadlessAuthentication wire message accurately.
	var meta pbEncoder
	meta.appendString(1, "9d7b4e63-1500-57a1-a55e-dad53840796e")
	var hdr pbEncoder
	hdr.appendString(1, "headless_authentication")
	hdr.appendString(3, "v1")
	hdr.appendMessage(4, meta.buf)
	var ha pbEncoder
	ha.appendMessage(1, hdr.buf)
	ha.appendString(2, "alice")
	ha.appendInt32(4, int32(HeadlessStatePending))
	ha.appendString(6, "10.0.0.42:54321")

	decoded, err := decodeHeadlessAuth(ha.buf)
	if err != nil {
		t.Fatalf("decodeHeadlessAuth: %v", err)
	}
	if decoded.ID != "9d7b4e63-1500-57a1-a55e-dad53840796e" || decoded.User != "alice" ||
		decoded.State != HeadlessStatePending || decoded.ClientIPAddress != "10.0.0.42:54321" {
		t.Fatalf("unexpected decoded headless resource: %+v", decoded)
	}

	// Verify encodeWebAuthnMFAResponsePB produces valid protobuf for MFAAuthenticateResponse{Webauthn}.
	assertion := &WebAuthnAssertionResponse{
		ID:    base64.RawURLEncoding.EncodeToString([]byte("cred-id")),
		RawID: base64.RawURLEncoding.EncodeToString([]byte("cred-id")),
		Type:  "public-key",
		Response: WebAuthnAuthenticatorAssertion{
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString([]byte(`{"type":"webauthn.get"}`)),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString([]byte("authdata")),
			Signature:         base64.RawURLEncoding.EncodeToString([]byte("der-sig")),
		},
	}
	pbBytes, err := encodeWebAuthnMFAResponsePB(assertion)
	if err != nil || len(pbBytes) == 0 {
		t.Fatalf("encodeWebAuthnMFAResponsePB failed: err=%v len=%d", err, len(pbBytes))
	}
}
