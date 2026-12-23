package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseProxyAddress(t *testing.T) {
	cases := []struct {
		in      string
		host    string
		webAddr string
		sshAddr string
		wantErr bool
	}{
		{"example.com", "example.com", "example.com:443", "example.com:3023", false},
		{"localhost:3080", "localhost", "localhost:3080", "localhost:3023", false},
		{"host.example.com:8080,8023", "host.example.com", "host.example.com:8080", "host.example.com:8023", false},
		{"https://teleport.example.com:4443/", "teleport.example.com", "teleport.example.com:4443", "teleport.example.com:3023", false},
		{"[::1]:3080", "::1", "[::1]:3080", "[::1]:3023", false},
		{"", "", "", "", true},
	}

	for _, tc := range cases {
		got, err := ParseProxyAddress(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseProxyAddress(%q) expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseProxyAddress(%q) unexpected error: %v", tc.in, err)
		}
		if got.Host != tc.host || got.WebAddr != tc.webAddr || got.SSHAddr != tc.sshAddr {
			t.Fatalf("ParseProxyAddress(%q) = %+v, want host=%s web=%s ssh=%s", tc.in, got, tc.host, tc.webAddr, tc.sshAddr)
		}
	}
}

func TestPingFailClosedWhenTLSRoutingDisabled(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PingResponse{
			ClusterName:   "legacy.cluster",
			ServerVersion: "18.11.16",
			Proxy:         ProxySettings{TLSRoutingEnabled: false},
		})
	}))
	defer srv.Close()

	addr, err := ParseProxyAddress(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewWebClient(WebClientOptions{Proxy: addr, Insecure: true})
	_, err = client.Ping(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "TLS routing enabled") {
		t.Fatalf("expected fail-closed TLS routing error, got: %v", err)
	}
}

func TestHTMLErrorResponseHandledCleanly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>"))
	}))
	defer srv.Close()

	addr, _ := ParseProxyAddress(srv.URL)
	client := NewWebClient(WebClientOptions{Proxy: addr, Insecure: true})
	_, err := client.Ping(context.Background(), "")
	apiErr, ok := err.(*APIError)
	if !ok || !apiErr.IsHTML || apiErr.StatusCode != 502 {
		t.Fatalf("expected HTML APIError(502), got %#v", err)
	}
}

func TestKeyPairAndCertValidation(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadKeyPair(kp.SSHPrivateKeyPEM, kp.TLSPrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !publicKeysEqual(kp.TLSPublicKey, reloaded.TLSPublicKey) {
		t.Fatal("reloaded TLS public key mismatch")
	}

	now := time.Now().UTC()
	tlsCertPEM, caPEM := makeTestX509Cert(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Hour))
	sshCertBytes, sshCAKey := makeTestSSHCert(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Hour))

	resp := &CLILoginResponse{
		Username: "alice",
		Cert:     sshCertBytes,
		TLSCert:  tlsCertPEM,
		HostSigners: []HostSigner{
			{
				DomainName:   "local.teleport.test",
				TLSCerts:     [][]byte{caPEM},
				CheckingKeys: [][]byte{sshCAKey},
			},
		},
	}

	validated, err := ValidateLoginResponse(resp, kp, "alice", "local.teleport.test", now)
	if err != nil {
		t.Fatalf("ValidateLoginResponse failed: %v", err)
	}
	if validated.X509.Username != "alice" || validated.X509.TeleportCluster != "local.teleport.test" {
		t.Fatalf("unexpected parsed X.509 identity: %+v", validated.X509)
	}
	if validated.SSH.KeyID != "alice" || len(validated.SSH.Roles) != 1 || validated.SSH.Roles[0] != "dev-ssh" {
		t.Fatalf("unexpected parsed SSH cert: %+v", validated.SSH)
	}

	// Negative: username mismatch must fail closed.
	if _, err := ValidateLoginResponse(resp, kp, "bob", "local.teleport.test", now); err == nil {
		t.Fatal("expected error for mismatched username")
	}
	// Negative: expired cert (or within 5s buffer) must fail closed.
	if _, err := ValidateLoginResponse(resp, kp, "alice", "local.teleport.test", now.Add(time.Hour-2*time.Second)); err == nil {
		t.Fatal("expected error for cert within 5s expiry buffer")
	}
	// Negative: wrong keypair must fail closed.
	otherKP, _ := GenerateKeyPair()
	if _, err := ValidateLoginResponse(resp, otherKP, "alice", "local.teleport.test", now); err == nil {
		t.Fatal("expected error for mismatched private key")
	}
}

func TestSSOCallbackAESGCMFlow(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tlsCertPEM, caPEM := makeTestX509Cert(t, kp, "sso-alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Hour))
	sshCertBytes, sshCAKey := makeTestSSHCert(t, kp, "sso-alice", "local.teleport.test", now.Add(-time.Minute), now.Add(time.Hour))

	expectedResp := &CLILoginResponse{
		Username: "sso-alice",
		Cert:     sshCertBytes,
		TLSCert:  tlsCertPEM,
		HostSigners: []HostSigner{
			{DomainName: "local.teleport.test", TLSCerts: [][]byte{caPEM}, CheckingKeys: [][]byte{sshCAKey}},
		},
	}

	var capturedRedirect string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/webapi/github/login/console":
			var req SSOLoginConsoleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			capturedRedirect = req.RedirectURL
			_ = json.NewEncoder(w).Encode(SSOLoginConsoleResponse{
				RedirectURL: "https://idp.example.test/authorize?state=abc",
			})
		case "/web/msg/info/login_success":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	addr, _ := ParseProxyAddress(srv.URL)
	client := NewWebClient(WebClientOptions{Proxy: addr, Insecure: true})

	gotResp, err := client.LoginSSO(context.Background(), SSOLoginOptions{
		Protocol:    "github",
		ConnectorID: "github",
		Keys:        kp,
		OnAuthURL: func(authURL string) {
			// Simulate browser completing IdP flow and hitting local loopback /callback with AES-GCM sealed response.
			go func() {
				u, _ := url.Parse(capturedRedirect)
				secretHex := u.Query().Get("secret_key")
				keyBytes := make([]byte, 32)
				for i := 0; i < 32; i++ {
					var b byte
					_, _ = fmtSscanfHex(secretHex[i*2:i*2+2], &b)
					keyBytes[i] = b
				}
				sealed, err := SealLoginResponse(expectedResp, keyBytes)
				if err != nil {
					return
				}
				q := u.Query()
				q.Set("response", string(sealed))
				u.RawQuery = q.Encode()
				httpNoFollow := &http.Client{
					CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				}
				resp, err := httpNoFollow.Get(u.String())
				if err == nil {
					resp.Body.Close()
				}
			}()
		},
	})
	if err != nil {
		t.Fatalf("LoginSSO failed: %v", err)
	}
	if gotResp.Username != "sso-alice" {
		t.Fatalf("expected sso-alice, got %q", gotResp.Username)
	}
}

func TestValidateClientRedirect(t *testing.T) {
	if err := ValidateClientRedirect("http://127.0.0.1:54321/callback?secret_key=abcdef"); err != nil {
		t.Fatalf("valid loopback callback rejected: %v", err)
	}
	bad := []string{
		"http://evil.example.com:8080/callback?secret_key=abc",
		"http://127.0.0.1:8080/wrong?secret_key=abc",
		"http://127.0.0.1:8080/callback",
		"http://127.0.0.1:8080/callback?secret_key=a&secret_key=b",
		"http://127.0.0.1:8080/callback?secret_key=a#frag",
		"http://user@127.0.0.1:8080/callback?secret_key=a",
	}
	for _, u := range bad {
		if err := ValidateClientRedirect(u); err == nil {
			t.Fatalf("expected ValidateClientRedirect(%q) to fail", u)
		}
	}
}

func fmtSscanfHex(h string, out *byte) (int, error) {
	var v byte
	for i := 0; i < 2; i++ {
		v <<= 4
		c := h[i]
		switch {
		case c >= '0' && c <= '9':
			v |= c - '0'
		case c >= 'a' && c <= 'f':
			v |= c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v |= c - 'A' + 10
		}
	}
	*out = v
	return 1, nil
}

func makeTestX509Cert(t *testing.T, kp *KeyPair, user, cluster string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cluster, Organization: []string{cluster}},
		NotBefore:             notBefore,
		NotAfter:              notAfter.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	userTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:    user,
			Organization:  []string{"dev-ssh"},
			Locality:      []string{"root", "-teleport-internal-join"},
			StreetAddress: []string{cluster},
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: oidTeleportCluster, Value: cluster},
				{Type: oidUserType, Value: "local"},
			},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	userDER, err := x509.CreateCertificate(rand.Reader, userTmpl, caCert, kp.TLSPublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	userPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: userDER})
	return userPEM, caPEM
}

func makeTestSSHCert(t *testing.T, kp *KeyPair, user, cluster string, validAfter, validBefore time.Time) ([]byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}

	encodeWire := func(s string) string {
		b := make([]byte, 4+len(s))
		binary.BigEndian.PutUint32(b[:4], uint32(len(s)))
		copy(b[4:], s)
		return string(b)
	}

	cert := &ssh.Certificate{
		Key:             kp.SSHPublicKey,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           user,
		ValidPrincipals: []string{"root", "-teleport-internal-join"},
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"permit-pty":                "",
				"teleport-roles":            encodeWire(`{"roles":["dev-ssh"]}`),
				"teleport-route-to-cluster": encodeWire(cluster),
			},
		},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert), ssh.MarshalAuthorizedKey(caSigner.PublicKey())
}

// Keep asn1 import exercised if OIDs change.
var _ asn1.ObjectIdentifier
