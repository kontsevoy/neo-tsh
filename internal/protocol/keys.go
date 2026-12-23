package protocol

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// KeyPair holds a freshly generated (or loaded) pair of SSH and TLS keys for a user login.
// Per spec §3.1: SSH uses Ed25519 (OpenSSH private key PEM + authorized_keys pub),
// TLS uses ECDSA P-256 (PKCS#8 private key PEM + PKIX/SPKI public key PEM).
type KeyPair struct {
	SSHPrivateKey    crypto.Signer
	SSHPrivateKeyPEM []byte
	SSHPublicKey     ssh.PublicKey
	SSHPublicKeyAuth []byte // OpenSSH authorized_keys format

	TLSPrivateKey    crypto.Signer
	TLSPrivateKeyPEM []byte
	TLSPublicKey     crypto.PublicKey
	TLSPublicKeyPEM  []byte // PKIX/SPKI PEM (or PKCS#1 for RSA)
}

// GenerateKeyPair generates independent Ed25519 SSH and ECDSA P-256 TLS keypairs using CSPRNG.
func GenerateKeyPair() (*KeyPair, error) {
	// 1. SSH Ed25519 keypair
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate SSH ed25519 key: %w", err)
	}
	sshPrivBlock, err := ssh.MarshalPrivateKey(edPriv, "")
	if err != nil {
		return nil, fmt.Errorf("marshal SSH private key: %w", err)
	}
	sshPrivPEM := pem.EncodeToMemory(sshPrivBlock)

	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		return nil, fmt.Errorf("derive SSH public key: %w", err)
	}
	sshPubAuth := ssh.MarshalAuthorizedKey(sshPub)

	// 2. TLS ECDSA P-256 keypair
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate TLS ECDSA key: %w", err)
	}
	tlsPrivDER, err := x509.MarshalPKCS8PrivateKey(ecPriv)
	if err != nil {
		return nil, fmt.Errorf("marshal TLS private key: %w", err)
	}
	tlsPrivPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: tlsPrivDER,
	})

	tlsPubPEM, err := MarshalTLSPublicKey(&ecPriv.PublicKey)
	if err != nil {
		return nil, err
	}

	return &KeyPair{
		SSHPrivateKey:    edPriv,
		SSHPrivateKeyPEM: sshPrivPEM,
		SSHPublicKey:     sshPub,
		SSHPublicKeyAuth: sshPubAuth,
		TLSPrivateKey:    ecPriv,
		TLSPrivateKeyPEM: tlsPrivPEM,
		TLSPublicKey:     &ecPriv.PublicKey,
		TLSPublicKeyPEM:  tlsPubPEM,
	}, nil
}

// LoadKeyPair loads existing SSH and TLS private key PEM bytes into a KeyPair.
func LoadKeyPair(sshPrivPEM, tlsPrivPEM []byte) (*KeyPair, error) {
	kp := &KeyPair{
		SSHPrivateKeyPEM: sshPrivPEM,
		TLSPrivateKeyPEM: tlsPrivPEM,
	}

	if len(sshPrivPEM) > 0 {
		rawKey, err := ssh.ParseRawPrivateKey(sshPrivPEM)
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		signer, ok := rawKey.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("SSH private key does not implement crypto.Signer")
		}
		sshPub, err := ssh.NewPublicKey(signer.Public())
		if err != nil {
			return nil, fmt.Errorf("derive SSH public key: %w", err)
		}
		kp.SSHPrivateKey = signer
		kp.SSHPublicKey = sshPub
		kp.SSHPublicKeyAuth = ssh.MarshalAuthorizedKey(sshPub)
	}

	if len(tlsPrivPEM) > 0 {
		block, _ := pem.Decode(tlsPrivPEM)
		if block == nil {
			return nil, fmt.Errorf("parse TLS private key: invalid PEM")
		}
		var signer crypto.Signer
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			s, ok := key.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("TLS private key does not implement crypto.Signer")
			}
			signer = s
		} else if ecKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			signer = ecKey
		} else if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			signer = rsaKey
		} else {
			return nil, fmt.Errorf("parse TLS private key: unsupported key format")
		}
		pubPEM, err := MarshalTLSPublicKey(signer.Public())
		if err != nil {
			return nil, err
		}
		kp.TLSPrivateKey = signer
		kp.TLSPublicKey = signer.Public()
		kp.TLSPublicKeyPEM = pubPEM
	}

	return kp, nil
}

// MarshalTLSPublicKey encodes a TLS public key as PEM (PKIX/SPKI for ECDSA/Ed25519, PKCS#1 for RSA)
// matching spec §3.1.
func MarshalTLSPublicKey(pub crypto.PublicKey) ([]byte, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		der := x509.MarshalPKCS1PublicKey(k)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PUBLIC KEY",
			Bytes: der,
		}), nil
	default:
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("marshal TLS public key: %w", err)
		}
		return pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: der,
		}), nil
	}
}
