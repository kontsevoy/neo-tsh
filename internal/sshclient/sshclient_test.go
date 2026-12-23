package sshclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParsePortForward(t *testing.T) {
	valid := []struct {
		in         string
		wantListen string
		wantTarget string
	}{
		{"8080:127.0.0.1:80", "127.0.0.1:8080", "127.0.0.1:80"},
		{"127.0.0.1:5432:db.internal:5432", "127.0.0.1:5432", "db.internal:5432"},
		{"localhost:9000:10.0.0.5:9090", "localhost:9000", "10.0.0.5:9090"},
		{"[::1]:8080:[::1]:80", "[::1]:8080", "[::1]:80"},
	}
	for _, tc := range valid {
		got, err := ParsePortForward(tc.in)
		if err != nil {
			t.Fatalf("ParsePortForward(%q) unexpected error: %v", tc.in, err)
		}
		if got.ListenAddr() != tc.wantListen || got.TargetAddr() != tc.wantTarget {
			t.Fatalf("ParsePortForward(%q) = listen:%s target:%s, want listen:%s target:%s",
				tc.in, got.ListenAddr(), got.TargetAddr(), tc.wantListen, tc.wantTarget)
		}
	}

	invalid := []string{
		"",
		"8080:127.0.0.1",
		"0.0.0.0:8080:127.0.0.1:80", // non-loopback bind MUST fail closed
		"192.168.1.5:8080:127.0.0.1:80",
		"99999:127.0.0.1:80",
		"8080:127.0.0.1:0",
		"[::1:8080:127.0.0.1:80",
	}
	for _, raw := range invalid {
		if got, err := ParsePortForward(raw); err == nil {
			t.Fatalf("ParsePortForward(%q) expected error, got %+v", raw, got)
		}
	}
}

func TestBuildHostKeyCallbackVerification(t *testing.T) {
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)

	_, otherCAPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherCASigner, _ := ssh.NewSignerFromKey(otherCAPriv)

	hostPubRaw, _, _ := ed25519.GenerateKey(rand.Reader)
	hostPub, _ := ssh.NewPublicKey(hostPubRaw)

	now := time.Now()
	makeHostCert := func(signer ssh.Signer, certType uint32, principals []string, va, vb time.Time) *ssh.Certificate {
		c := &ssh.Certificate{
			Key:             hostPub,
			CertType:        certType,
			KeyId:           "harness-node",
			ValidPrincipals: principals,
			ValidAfter:      uint64(va.Unix()),
			ValidBefore:     uint64(vb.Unix()),
		}
		if err := c.SignCert(rand.Reader, signer); err != nil {
			t.Fatal(err)
		}
		return c
	}

	cb := BuildHostKeyCallback([]ssh.PublicKey{caSigner.PublicKey()}, "harness-node", "local.teleport.test")

	// 1. Valid host cert with cluster-qualified principal succeeds.
	validCert := makeHostCert(caSigner, ssh.HostCert, []string{"harness-node.local.teleport.test"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := cb("harness-node:0", nil, validCert); err != nil {
		t.Fatalf("valid host cert rejected: %v", err)
	}

	// 2. Bare non-cert host key MUST fail closed.
	if err := cb("harness-node:0", nil, hostPub); err == nil {
		t.Fatal("expected bare host key to be rejected")
	}

	// 3. Host cert signed by untrusted CA MUST fail closed.
	wrongCACert := makeHostCert(otherCASigner, ssh.HostCert, []string{"harness-node.local.teleport.test"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := cb("harness-node:0", nil, wrongCACert); err == nil {
		t.Fatal("expected host cert signed by wrong CA to be rejected")
	}

	// 4. Host cert for a different node hostname MUST fail closed.
	wrongHostCert := makeHostCert(caSigner, ssh.HostCert, []string{"other-node.local.teleport.test"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := cb("harness-node:0", nil, wrongHostCert); err == nil {
		t.Fatal("expected host cert with mismatched principal to be rejected")
	}

	// 5. User cert presented as host cert MUST fail closed.
	userCert := makeHostCert(caSigner, ssh.UserCert, []string{"harness-node.local.teleport.test"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := cb("harness-node:0", nil, userCert); err == nil {
		t.Fatal("expected user cert presented as host cert to be rejected")
	}

	// 6. Expired host cert MUST fail closed.
	expiredCert := makeHostCert(caSigner, ssh.HostCert, []string{"harness-node.local.teleport.test"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err := cb("harness-node:0", nil, expiredCert); err == nil {
		t.Fatal("expected expired host cert to be rejected")
	}
}
