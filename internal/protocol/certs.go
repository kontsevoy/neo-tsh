package protocol

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Spec §4.1: Teleport custom OIDs encoded as X.509 Subject ExtraNames.
var (
	oidKubeUsers        = asn1.ObjectIdentifier{1, 3, 9999, 1, 1}
	oidKubeGroups       = asn1.ObjectIdentifier{1, 3, 9999, 1, 2}
	oidKubeCluster      = asn1.ObjectIdentifier{1, 3, 9999, 1, 3}
	oidTeleportCluster  = asn1.ObjectIdentifier{1, 3, 9999, 1, 7}
	oidMFAVerified      = asn1.ObjectIdentifier{1, 3, 9999, 1, 8}
	oidLoginIP          = asn1.ObjectIdentifier{1, 3, 9999, 1, 9}
	oidPrivateKeyPolicy = asn1.ObjectIdentifier{1, 3, 9999, 1, 15}
	oidUserType         = asn1.ObjectIdentifier{1, 3, 9999, 1, 20}
	oidActiveRequests   = asn1.ObjectIdentifier{1, 3, 9999, 2, 8}
	oidDisallowReissue  = asn1.ObjectIdentifier{1, 3, 9999, 2, 9}
	oidPinnedIP         = asn1.ObjectIdentifier{1, 3, 9999, 2, 15}
	oidCAClusterName    = asn1.ObjectIdentifier{1, 3, 9999, 4, 1}
)

// Spec §7.3: treat certs within 5 seconds of expiry as expired.
const CertExpiryBuffer = 5 * time.Second

// ParsedX509Identity holds Teleport identity fields decoded from an X.509 user certificate.
type ParsedX509Identity struct {
	Cert             *x509.Certificate
	Username         string
	Roles            []string
	Usage            []string
	Principals       []string
	RouteToCluster   string
	TeleportCluster  string
	IssuerCluster    string
	MFAVerified      string
	LoginIP          string
	PinnedIP         string
	PrivateKeyPolicy string
	UserType         string
	ActiveRequests   []string
	DisallowReissue  bool
	KubeCluster      string
	KubeUsers        []string
	KubeGroups       []string
	Traits           map[string][]string
	NotBefore        time.Time
	NotAfter         time.Time
}

// ParsedSSHCert holds Teleport metadata decoded from an OpenSSH user certificate.
type ParsedSSHCert struct {
	Cert                  *ssh.Certificate
	KeyID                 string
	ValidPrincipals       []string
	ValidAfter            time.Time
	ValidBefore           time.Time
	Roles                 []string
	RouteToCluster        string
	ActiveRequests        []string
	LoginIP               string
	PrivateKeyPolicy      string
	MFAVerified           string
	PermitPTY             bool
	PermitPortForwarding  bool
	PermitAgentForwarding bool
	PermitX11Forwarding   bool
	Extensions            []string
}

// ParseX509UserCert parses a PEM-encoded Teleport X.509 user certificate (spec §4.1).
func ParseX509UserCert(certPEM []byte) (*ParsedX509Identity, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid X.509 certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}

	id := &ParsedX509Identity{
		Cert:       cert,
		Username:   cert.Subject.CommonName,
		Roles:      append([]string(nil), cert.Subject.Organization...),
		Usage:      append([]string(nil), cert.Subject.OrganizationalUnit...),
		Principals: append([]string(nil), cert.Subject.Locality...),
		NotBefore:  cert.NotBefore,
		NotAfter:   cert.NotAfter,
		Traits:     make(map[string][]string),
	}

	if len(cert.Subject.StreetAddress) > 0 {
		id.RouteToCluster = cert.Subject.StreetAddress[0]
	}

	for _, pc := range cert.Subject.PostalCode {
		var t map[string][]string
		if err := json.Unmarshal([]byte(pc), &t); err == nil {
			for k, v := range t {
				if v != nil {
					id.Traits[k] = v
				}
			}
		}
	}

	// Issuer cluster: OID 1.3.9999.4.1 takes precedence over Issuer O= / CN= (spec §4.1).
	for _, tv := range cert.Issuer.Names {
		if tv.Type.Equal(oidCAClusterName) {
			if s, ok := tv.Value.(string); ok && s != "" {
				id.IssuerCluster = s
			}
		}
	}
	if id.IssuerCluster == "" {
		if len(cert.Issuer.Organization) > 0 {
			id.IssuerCluster = cert.Issuer.Organization[0]
		} else {
			id.IssuerCluster = cert.Issuer.CommonName
		}
	}

	// Subject ExtraNames carry Teleport custom OIDs (quirks §5).
	for _, tv := range cert.Subject.Names {
		val, ok := tv.Value.(string)
		if !ok {
			continue
		}
		switch {
		case tv.Type.Equal(oidTeleportCluster):
			id.TeleportCluster = val
		case tv.Type.Equal(oidMFAVerified):
			id.MFAVerified = val
		case tv.Type.Equal(oidLoginIP):
			id.LoginIP = val
		case tv.Type.Equal(oidPinnedIP):
			id.PinnedIP = val
		case tv.Type.Equal(oidPrivateKeyPolicy):
			id.PrivateKeyPolicy = val
		case tv.Type.Equal(oidUserType):
			id.UserType = val
		case tv.Type.Equal(oidKubeCluster):
			id.KubeCluster = val
		case tv.Type.Equal(oidKubeUsers):
			id.KubeUsers = append(id.KubeUsers, val)
		case tv.Type.Equal(oidKubeGroups):
			id.KubeGroups = append(id.KubeGroups, val)
		case tv.Type.Equal(oidActiveRequests):
			id.ActiveRequests = append(id.ActiveRequests, val)
		case tv.Type.Equal(oidDisallowReissue):
			id.DisallowReissue = strings.EqualFold(val, "true")
		}
	}

	return id, nil
}

// ParseSSHUserCert parses an authorized_keys-format OpenSSH user certificate (spec §4.2).
func ParseSSHUserCert(certBytes []byte) (*ParsedSSHCert, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		return nil, fmt.Errorf("parse SSH certificate: %w", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("SSH key is not a certificate")
	}

	out := &ParsedSSHCert{
		Cert:            cert,
		KeyID:           cert.KeyId,
		ValidPrincipals: append([]string(nil), cert.ValidPrincipals...),
		ValidAfter:      time.Unix(int64(cert.ValidAfter), 0).UTC(),
		ValidBefore:     time.Unix(int64(cert.ValidBefore), 0).UTC(),
	}

	for name, rawVal := range cert.Extensions {
		out.Extensions = append(out.Extensions, name)
		val := decodeSSHWireString(rawVal)
		switch name {
		case "permit-pty":
			out.PermitPTY = true
		case "permit-port-forwarding":
			out.PermitPortForwarding = true
		case "permit-agent-forwarding":
			out.PermitAgentForwarding = true
		case "permit-X11-forwarding":
			out.PermitX11Forwarding = true
		case "login-ip":
			out.LoginIP = val
		case "private-key-policy":
			out.PrivateKeyPolicy = val
		case "mfa-verified":
			out.MFAVerified = val
		case "teleport-route-to-cluster":
			out.RouteToCluster = val
		case "teleport-roles":
			var r struct {
				Roles []string `json:"roles"`
			}
			if json.Unmarshal([]byte(val), &r) == nil {
				out.Roles = r.Roles
			}
		case "teleport-active-requests":
			var ar struct {
				AccessRequests []string `json:"access_requests"`
			}
			if json.Unmarshal([]byte(val), &ar) == nil {
				out.ActiveRequests = ar.AccessRequests
			}
		}
	}

	return out, nil
}

// decodeSSHWireString decodes an OpenSSH extension value that carries a 4-byte
// big-endian length-prefixed string payload (quirks §5), falling back to raw text.
func decodeSSHWireString(s string) string {
	b := []byte(s)
	if len(b) >= 4 {
		n := binary.BigEndian.Uint32(b[:4])
		if int(n) == len(b)-4 {
			return string(b[4:])
		}
	}
	return s
}

// ValidatedLogin holds verified certificates and host signers from a login response.
type ValidatedLogin struct {
	Username    string
	X509        *ParsedX509Identity
	SSH         *ParsedSSHCert
	HostSigners []HostSigner
}

// ValidateLoginResponse runs all mandatory fail-closed certificate checks (spec §3.1 step 5, §2.3).
func ValidateLoginResponse(resp *CLILoginResponse, keys *KeyPair, expectedUser, expectedCluster string, now time.Time) (*ValidatedLogin, error) {
	if resp == nil {
		return nil, fmt.Errorf("empty login response")
	}
	if resp.Username == "" {
		return nil, fmt.Errorf("login response missing username")
	}
	if expectedUser != "" && resp.Username != expectedUser {
		return nil, fmt.Errorf("certificate username mismatch: got %q, expected %q", resp.Username, expectedUser)
	}
	if len(resp.HostSigners) == 0 {
		return nil, fmt.Errorf("login response returned no trusted host signers")
	}

	// Validate every returned Host CA certificate and SSH checking key before trusting.
	for _, hs := range resp.HostSigners {
		if hs.DomainName == "" {
			return nil, fmt.Errorf("host signer missing domain_name")
		}
		if len(hs.TLSCerts) == 0 {
			return nil, fmt.Errorf("host signer for %q returned no TLS CA certificates", hs.DomainName)
		}
		for _, caPEM := range hs.TLSCerts {
			blk, _ := pem.Decode(caPEM)
			if blk == nil {
				return nil, fmt.Errorf("invalid TLS CA PEM for cluster %q", hs.DomainName)
			}
			if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
				return nil, fmt.Errorf("invalid TLS CA cert for cluster %q: %w", hs.DomainName, err)
			}
		}
		for _, chk := range hs.CheckingKeys {
			if _, _, _, _, err := ssh.ParseAuthorizedKey(chk); err != nil {
				return nil, fmt.Errorf("invalid SSH Host CA key for cluster %q: %w", hs.DomainName, err)
			}
		}
	}

	result := &ValidatedLogin{
		Username:    resp.Username,
		HostSigners: resp.HostSigners,
	}

	// Validate X.509 user certificate.
	if len(resp.TLSCert) == 0 {
		return nil, fmt.Errorf("login response missing TLS user certificate")
	}
	x509ID, err := ParseX509UserCert(resp.TLSCert)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS user certificate: %w", err)
	}
	if err := ValidateX509Identity(x509ID, keys.TLSPublicKey, resp.Username, expectedCluster, now); err != nil {
		return nil, err
	}
	result.X509 = x509ID

	// Validate SSH user certificate (present whenever SSHPublicKey was sent).
	if len(resp.Cert) > 0 {
		sshCert, err := ParseSSHUserCert(resp.Cert)
		if err != nil {
			return nil, fmt.Errorf("invalid SSH user certificate: %w", err)
		}
		if err := ValidateSSHCert(sshCert, keys.SSHPublicKey, resp.Username, now); err != nil {
			return nil, err
		}
		result.SSH = sshCert
	}

	return result, nil
}

// ValidateX509Identity enforces X.509 user cert invariants (spec §2, §3.1, §4.1, §7.3).
func ValidateX509Identity(id *ParsedX509Identity, expectedPub crypto.PublicKey, expectedUser, expectedCluster string, now time.Time) error {
	if id.Cert.IsCA {
		return fmt.Errorf("X.509 user certificate must not be a CA")
	}
	if expectedPub != nil && !publicKeysEqual(id.Cert.PublicKey, expectedPub) {
		return fmt.Errorf("X.509 certificate public key does not match local TLS private key")
	}
	if expectedUser != "" && id.Username != expectedUser {
		return fmt.Errorf("X.509 certificate CN %q does not match user %q", id.Username, expectedUser)
	}
	if id.TeleportCluster == "" {
		return fmt.Errorf("X.509 certificate missing Teleport cluster OID (1.3.9999.1.7)")
	}
	if id.IssuerCluster != "" && id.TeleportCluster != id.IssuerCluster {
		return fmt.Errorf("X.509 certificate cluster %q does not match issuer cluster %q", id.TeleportCluster, id.IssuerCluster)
	}
	if expectedCluster != "" && id.RouteToCluster != "" && id.RouteToCluster != expectedCluster && id.TeleportCluster != expectedCluster {
		return fmt.Errorf("X.509 certificate cluster %q (route %q) does not match expected cluster %q", id.TeleportCluster, id.RouteToCluster, expectedCluster)
	}
	if now.Before(id.NotBefore) {
		return fmt.Errorf("X.509 certificate is not yet valid (NotBefore %s, clock skew?)", id.NotBefore.Format(time.RFC3339))
	}
	if !now.Add(CertExpiryBuffer).Before(id.NotAfter) {
		return fmt.Errorf("X.509 certificate is expired (NotAfter %s)", id.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// ValidateSSHCert enforces SSH user cert invariants (spec §2, §3.1, §4.2, §7.3).
func ValidateSSHCert(c *ParsedSSHCert, expectedPub ssh.PublicKey, expectedUser string, now time.Time) error {
	if c.Cert.CertType != ssh.UserCert {
		return fmt.Errorf("SSH certificate type %d is not a user certificate", c.Cert.CertType)
	}
	if expectedPub != nil && !bytes.Equal(c.Cert.Key.Marshal(), expectedPub.Marshal()) {
		return fmt.Errorf("SSH certificate public key does not match local SSH private key")
	}
	if expectedUser != "" && c.KeyID != expectedUser {
		return fmt.Errorf("SSH certificate KeyID %q does not match user %q", c.KeyID, expectedUser)
	}
	if now.Before(c.ValidAfter) {
		return fmt.Errorf("SSH certificate is not yet valid (ValidAfter %s)", c.ValidAfter.Format(time.RFC3339))
	}
	if !now.Add(CertExpiryBuffer).Before(c.ValidBefore) {
		return fmt.Errorf("SSH certificate is expired (ValidBefore %s)", c.ValidBefore.Format(time.RFC3339))
	}
	return nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ka := a.(type) {
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		return ok && ka.Equal(kb)
	case ed25519.PublicKey:
		kb, ok := b.(ed25519.PublicKey)
		return ok && ka.Equal(kb)
	case *rsa.PublicKey:
		kb, ok := b.(*rsa.PublicKey)
		return ok && ka.Equal(kb)
	default:
		return false
	}
}

// VisiblePrincipals filters internal Teleport principals (like -teleport-internal-join) for display.
func VisiblePrincipals(principals []string) []string {
	out := make([]string, 0, len(principals))
	for _, p := range principals {
		if p == "" || strings.HasPrefix(p, "-teleport-") {
			continue
		}
		out = append(out, p)
	}
	return out
}
