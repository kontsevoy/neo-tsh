package store

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"neo-tsh/internal/protocol"
)

// AddKeysToAgent adds the user's SSH private key + SSH certificate to the running ssh-agent
// according to mode ("auto", "yes", "only", "no").
func AddKeysToAgent(mode string, keys *protocol.KeyPair, sshCert *protocol.ParsedSSHCert, comment string) (bool, error) {
	switch mode {
	case "", "no":
		return false, nil
	case "auto", "yes", "only":
	default:
		return false, fmt.Errorf("invalid --add-keys-to-agent value %q (expected auto, no, yes, or only)", mode)
	}

	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		if mode == "yes" || mode == "only" {
			return false, fmt.Errorf("SSH_AUTH_SOCK is not set; cannot add keys to ssh-agent")
		}
		return false, nil
	}

	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		if mode == "yes" || mode == "only" {
			return false, fmt.Errorf("connect to ssh-agent (%s): %w", sock, err)
		}
		return false, nil
	}
	defer conn.Close()

	ag := agent.NewClient(conn)
	if keys == nil || keys.SSHPrivateKey == nil || sshCert == nil || sshCert.Cert == nil {
		return false, nil
	}

	var lifetime uint32
	if rem := time.Until(sshCert.ValidBefore); rem > 0 {
		lifetime = uint32(rem.Seconds())
	}

	err = ag.Add(agent.AddedKey{
		PrivateKey:   keys.SSHPrivateKey,
		Certificate:  sshCert.Cert,
		Comment:      comment,
		LifetimeSecs: lifetime,
	})
	if err != nil {
		if mode == "yes" || mode == "only" {
			return false, fmt.Errorf("add SSH certificate to ssh-agent: %w", err)
		}
		return false, nil
	}
	return true, nil
}

// RemoveKeyFromAgent removes any keys/certs in ssh-agent matching the given authorized_keys public key.
func RemoveKeyFromAgent(pubAuth []byte) int {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" || len(pubAuth) == 0 {
		return 0
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubAuth)
	if err != nil {
		return 0
	}
	conn, err := net.DialTimeout("unix", sock, 1*time.Second)
	if err != nil {
		return 0
	}
	defer conn.Close()

	ag := agent.NewClient(conn)
	listed, err := ag.List()
	if err != nil {
		return 0
	}
	targetBlob := pub.Marshal()
	removed := 0
	for _, k := range listed {
		parsed, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		match := bytes.Equal(k.Blob, targetBlob)
		if cert, ok := parsed.(*ssh.Certificate); ok && bytes.Equal(cert.Key.Marshal(), targetBlob) {
			match = true
		}
		if match {
			if ag.Remove(parsed) == nil {
				removed++
			}
		}
	}
	return removed
}
