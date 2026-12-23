package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
)

func TestStatusLoggedOutValidAndCorrupted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TELEPORT_HOME", tmp)
	t.Setenv("NO_COLOR", "1")

	// 1. Logged out -> exit 1 + friendly card
	var out, errBuf bytes.Buffer
	if rc := Run([]string{"status"}, nil, &out, &errBuf); rc != 1 {
		t.Fatalf("status when logged out: rc=%d, want 1", rc)
	}
	if !strings.Contains(out.String(), "Not logged in") {
		t.Fatalf("expected 'Not logged in' card, got:\n%s", out.String())
	}

	// Seed a valid session in TELEPORT_HOME.
	st, err := store.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tlsCertPEM, caPEM := makeStatusCert(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(2*time.Hour))
	sshCertRaw, sshCA := makeStatusSSHCert(t, kp, "alice", now.Add(-time.Minute), now.Add(2*time.Hour))
	resp := &protocol.CLILoginResponse{
		Username: "alice",
		Cert:     sshCertRaw,
		TLSCert:  tlsCertPEM,
		HostSigners: []protocol.HostSigner{
			{DomainName: "local.teleport.test", TLSCerts: [][]byte{caPEM}, CheckingKeys: [][]byte{sshCA}},
		},
	}
	validated, err := protocol.ValidateLoginResponse(resp, kp, "alice", "local.teleport.test", now)
	if err != nil {
		t.Fatal(err)
	}
	proxy, _ := protocol.ParseProxyAddress("localhost:3080")
	paths, err := st.SaveLogin(store.SaveLoginInput{
		Proxy:           proxy,
		Keys:            kp,
		Response:        resp,
		Validated:       validated,
		SelectedCluster: "local.teleport.test",
		AuthConnector:   "local",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Valid text status (-v) -> exit 0
	out.Reset()
	errBuf.Reset()
	if rc := Run([]string{"status", "-v"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("status -v rc=%d, want 0\nout:\n%s\nerr:\n%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Active session") || !strings.Contains(out.String(), "local.teleport.test") || !strings.Contains(out.String(), "dev-ssh") {
		t.Fatalf("unexpected text status output:\n%s", out.String())
	}

	// 3. Valid JSON status -> exit 0 + valid JSON
	out.Reset()
	errBuf.Reset()
	if rc := Run([]string{"status", "-f", "json"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("status -f json rc=%d, want 0", rc)
	}
	var parsed statusOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON from status -f json: %v\n%s", err, out.String())
	}
	if parsed.Active == nil || !parsed.Active.Valid || parsed.Active.Username != "alice" || parsed.Active.Cluster != "local.teleport.test" {
		t.Fatalf("unexpected JSON status: %+v", parsed)
	}

	// 4. Valid YAML status -> exit 0 + valid YAML
	out.Reset()
	errBuf.Reset()
	if rc := Run([]string{"status", "--format=yaml", "--client"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("status --format=yaml rc=%d, want 0", rc)
	}
	var parsedYAML statusOutput
	if err := yaml.Unmarshal(out.Bytes(), &parsedYAML); err != nil {
		t.Fatalf("invalid YAML from status --format=yaml: %v\n%s", err, out.String())
	}
	if parsedYAML.Active == nil || !parsedYAML.Active.Valid {
		t.Fatalf("unexpected YAML status: %+v", parsedYAML)
	}

	// 5. Corrupted TLS cert -> exit 1 + fail-closed invalid card
	if err := os.WriteFile(paths.TLSCert, []byte("BROKEN"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := Run([]string{"status"}, nil, &out, &errBuf); rc != 1 {
		t.Fatalf("status with corrupted cert rc=%d, want 1", rc)
	}
	if !strings.Contains(out.String(), "Session invalid") {
		t.Fatalf("expected 'Session invalid' card, got:\n%s", out.String())
	}
}

func makeStatusCert(t *testing.T, kp *protocol.KeyPair, user, cluster string, nb, na time.Time) ([]byte, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cluster, Organization: []string{cluster}},
		NotBefore:             nb,
		NotAfter:              na.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	uTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:    user,
			Organization:  []string{"dev-ssh"},
			StreetAddress: []string{cluster},
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{1, 3, 9999, 1, 7}, Value: cluster},
			},
		},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
	}
	uDER, _ := x509.CreateCertificate(rand.Reader, uTmpl, caCert, kp.TLSPublicKey, caKey)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: uDER}), caPEM
}

func makeStatusSSHCert(t *testing.T, kp *protocol.KeyPair, user string, va, vb time.Time) ([]byte, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caKey)
	cert := &ssh.Certificate{
		Key:             kp.SSHPublicKey,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           user,
		ValidPrincipals: []string{"root", "-teleport-internal-join"},
		ValidAfter:      uint64(va.Unix()),
		ValidBefore:     uint64(vb.Unix()),
	}
	_ = cert.SignCert(rand.Reader, caSigner)
	return ssh.MarshalAuthorizedKey(cert), ssh.MarshalAuthorizedKey(caSigner.PublicKey())
}
