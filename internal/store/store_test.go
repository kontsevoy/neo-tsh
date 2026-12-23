package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"neo-tsh/internal/protocol"
)

func TestStoreSaveLoadCorruptExportAndLogout(t *testing.T) {
	tmp := t.TempDir()
	st, err := Open(tmp)
	if err != nil {
		t.Fatal(err)
	}

	kp, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tlsCertPEM, caPEM := makeCertFixture(t, kp, "alice", "local.teleport.test", now.Add(-time.Minute), now.Add(2*time.Hour))
	sshCertRaw, sshCA := makeSSHCertFixture(t, kp, "alice", now.Add(-time.Minute), now.Add(2*time.Hour))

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

	paths, err := st.SaveLogin(SaveLoginInput{
		Proxy:           proxy,
		Keys:            kp,
		Response:        resp,
		Validated:       validated,
		SelectedCluster: "local.teleport.test",
		AuthConnector:   "local",
	})
	if err != nil {
		t.Fatalf("SaveLogin failed: %v", err)
	}

	// Verify 0600 permissions on private keys.
	for _, p := range []string{paths.SSHKey, paths.TLSKey} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %o", p, fi.Mode().Perm())
		}
	}

	// Load valid session.
	sess, err := st.LoadSession("localhost", now)
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if sess.Profile.Username != "alice" || sess.Profile.Cluster != "local.teleport.test" {
		t.Fatalf("unexpected profile: %+v", sess.Profile)
	}

	// Export identities (openssh + kubernetes) and check overwrite protection.
	outSSH := filepath.Join(tmp, "exported-id")
	files, err := ExportIdentity(ExportOptions{
		OutPath:     outSSH,
		Format:      "openssh",
		Proxy:       proxy,
		Cluster:     "local.teleport.test",
		Keys:        kp,
		TLSCertPEM:  tlsCertPEM,
		SSHCertRaw:  sshCertRaw,
		HostSigners: resp.HostSigners,
	})
	if err != nil || len(files) != 3 {
		t.Fatalf("ExportIdentity(openssh) failed: files=%v err=%v", files, err)
	}
	if _, err := ExportIdentity(ExportOptions{OutPath: outSSH, Format: "openssh", Keys: kp}); err == nil {
		t.Fatal("expected overwrite protection error when --overwrite=false")
	}

	outKube := filepath.Join(tmp, "kubeconfig")
	if _, err := ExportIdentity(ExportOptions{
		OutPath:     outKube,
		Format:      "kubernetes",
		Proxy:       proxy,
		Cluster:     "local.teleport.test",
		KubeCluster: "prod-k8s",
		Keys:        kp,
		TLSCertPEM:  tlsCertPEM,
		HostSigners: resp.HostSigners,
	}); err != nil {
		t.Fatalf("ExportIdentity(kubernetes) failed: %v", err)
	}
	kb, _ := os.ReadFile(outKube)
	if !strings.Contains(string(kb), "kube-teleport-proxy-alpn.localhost") {
		t.Fatalf("kubeconfig missing expected tls-server-name:\n%s", string(kb))
	}

	// Corrupt TLS cert -> LoadSession MUST fail closed.
	if err := os.WriteFile(paths.TLSCert, []byte("CORRUPTED-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadSession("localhost", now); err == nil {
		t.Fatal("expected LoadSession to reject corrupted TLS certificate")
	}

	// Logout clears profile + keys + known_hosts.
	res, err := st.Logout("", "")
	if err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	if len(res.Removed) != 1 || res.Removed[0].ProxyHost != "localhost" {
		t.Fatalf("unexpected logout result: %+v", res)
	}
	if _, err := os.Stat(paths.TLSKey); !os.IsNotExist(err) {
		t.Fatal("expected TLS private key to be removed after logout")
	}

	// Second logout is cleanly idempotent.
	res2, err := st.Logout("", "")
	if err != nil || len(res2.Removed) != 0 {
		t.Fatalf("expected idempotent empty logout, got res=%+v err=%v", res2, err)
	}
}

func TestKnownHostsFormatAndPermissions(t *testing.T) {
	// 1. Proxy hostname == cluster name MUST keep all 3 entries without deduplication.
	if got := buildKnownHostPatterns("kontsevoy.teleport.sh", "kontsevoy.teleport.sh"); got != "kontsevoy.teleport.sh,kontsevoy.teleport.sh,*.kontsevoy.teleport.sh" {
		t.Fatalf("buildKnownHostPatterns(equal) = %q, want 3-entry non-deduplicated pattern", got)
	}
	// 2. Proxy hostname != cluster name produces <proxy>,<cluster>,*.<cluster>.
	if got := buildKnownHostPatterns("localhost", "local.teleport.test"); got != "localhost,local.teleport.test,*.local.teleport.test" {
		t.Fatalf("buildKnownHostPatterns(differ) = %q", got)
	}

	// 3. End-to-end SaveLogin + ExportIdentity verification for both equal and differing hosts.
	cases := []struct {
		name        string
		proxyAddr   string
		cluster     string
		wantPattern string
	}{
		{
			name:        "proxy_equals_cluster",
			proxyAddr:   "kontsevoy.teleport.sh:443",
			cluster:     "kontsevoy.teleport.sh",
			wantPattern: "kontsevoy.teleport.sh,kontsevoy.teleport.sh,*.kontsevoy.teleport.sh",
		},
		{
			name:        "proxy_differs_from_cluster",
			proxyAddr:   "localhost:3080",
			cluster:     "local.teleport.test",
			wantPattern: "localhost,local.teleport.test,*.local.teleport.test",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			st, err := Open(tmp)
			if err != nil {
				t.Fatal(err)
			}
			kp, err := protocol.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			tlsCertPEM, caPEM := makeCertFixture(t, kp, "alice", tc.cluster, now.Add(-time.Minute), now.Add(time.Hour))
			sshCertRaw, sshCA := makeSSHCertFixture(t, kp, "alice", now.Add(-time.Minute), now.Add(time.Hour))

			resp := &protocol.CLILoginResponse{
				Username: "alice",
				Cert:     sshCertRaw,
				TLSCert:  tlsCertPEM,
				HostSigners: []protocol.HostSigner{
					{DomainName: tc.cluster, TLSCerts: [][]byte{caPEM}, CheckingKeys: [][]byte{sshCA}},
				},
			}
			validated, err := protocol.ValidateLoginResponse(resp, kp, "alice", tc.cluster, now)
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := protocol.ParseProxyAddress(tc.proxyAddr)
			if err != nil {
				t.Fatal(err)
			}

			paths, err := st.SaveLogin(SaveLoginInput{
				Proxy:           proxy,
				Keys:            kp,
				Response:        resp,
				Validated:       validated,
				SelectedCluster: tc.cluster,
				AuthConnector:   "local",
			})
			if err != nil {
				t.Fatalf("SaveLogin: %v", err)
			}

			// Verify known_hosts mode is 0600 (matching official tsh).
			fi, err := os.Stat(paths.KnownHosts)
			if err != nil {
				t.Fatalf("stat known_hosts: %v", err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("known_hosts mode = %o, want 0600", fi.Mode().Perm())
			}

			khBytes, err := os.ReadFile(paths.KnownHosts)
			if err != nil {
				t.Fatalf("read known_hosts: %v", err)
			}
			wantPrefix := "@cert-authority " + tc.wantPattern + " "
			if !strings.HasPrefix(string(khBytes), wantPrefix) || !strings.Contains(string(khBytes), " type=host\n") {
				t.Fatalf("unexpected known_hosts content:\n%s\nwant prefix %q", string(khBytes), wantPrefix)
			}

			// Also verify identity file export writes the same 3-entry @cert-authority line.
			outFile := filepath.Join(tmp, "identity")
			if _, err := ExportIdentity(ExportOptions{
				OutPath:     outFile,
				Format:      "file",
				Proxy:       proxy,
				Cluster:     tc.cluster,
				Keys:        kp,
				TLSCertPEM:  tlsCertPEM,
				SSHCertRaw:  sshCertRaw,
				HostSigners: resp.HostSigners,
			}); err != nil {
				t.Fatalf("ExportIdentity(file): %v", err)
			}
			idBytes, err := os.ReadFile(outFile)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(idBytes), wantPrefix) {
				t.Fatalf("exported identity missing %q:\n%s", wantPrefix, string(idBytes))
			}
		})
	}
}

func makeCertFixture(t *testing.T, kp *protocol.KeyPair, user, cluster string, nb, na time.Time) ([]byte, []byte) {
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

func makeSSHCertFixture(t *testing.T, kp *protocol.KeyPair, user string, va, vb time.Time) ([]byte, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caKey)
	cert := &ssh.Certificate{
		Key:             kp.SSHPublicKey,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           user,
		ValidPrincipals: []string{"root"},
		ValidAfter:      uint64(va.Unix()),
		ValidBefore:     uint64(vb.Unix()),
	}
	_ = cert.SignCert(rand.Reader, caSigner)
	return ssh.MarshalAuthorizedKey(cert), ssh.MarshalAuthorizedKey(caSigner.PublicKey())
}
