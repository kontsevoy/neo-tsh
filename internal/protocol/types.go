package protocol

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// ProxyAddress represents a parsed Teleport proxy address in the format
// host[:https_port[,ssh_proxy_port]].
type ProxyAddress struct {
	Raw     string
	Host    string
	WebPort string
	SSHPort string
	WebAddr string
	SSHAddr string
}

// ParseProxyAddress parses a Teleport proxy address string.
// Supported forms:
//   - "example.com" -> web example.com:443, ssh example.com:3023
//   - "example.com:3080" -> web example.com:3080, ssh example.com:3023
//   - "example.com:8080,8023" -> web example.com:8080, ssh example.com:8023
//   - "https://example.com:3080" -> scheme stripped cleanly
func ParseProxyAddress(raw string) (*ProxyAddress, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("proxy address is empty")
	}
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/")

	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}

	var hostPart, webPort, sshPort string
	// Handle optional ",ssh_port" suffix
	if comma := strings.IndexByte(s, ','); comma >= 0 {
		sshPort = strings.TrimSpace(s[comma+1:])
		s = strings.TrimSpace(s[:comma])
	}

	// Split host and web port (handles IPv6 [::1]:3080 and host:3080)
	if strings.HasPrefix(s, "[") {
		if strings.Contains(s, "]:") {
			h, p, err := net.SplitHostPort(s)
			if err != nil {
				return nil, fmt.Errorf("invalid proxy address %q: %w", raw, err)
			}
			hostPart, webPort = h, p
		} else {
			hostPart = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy address %q: %w", raw, err)
		}
		hostPart, webPort = h, p
	} else if strings.Count(s, ":") > 1 {
		// Bare IPv6 address without brackets
		hostPart = s
	} else {
		hostPart = s
	}

	if hostPart == "" {
		return nil, fmt.Errorf("invalid proxy address %q: missing host", raw)
	}
	if webPort == "" {
		webPort = "443"
	}
	if sshPort == "" {
		sshPort = "3023"
	}

	return &ProxyAddress{
		Raw:     raw,
		Host:    hostPart,
		WebPort: webPort,
		SSHPort: sshPort,
		WebAddr: net.JoinHostPort(hostPart, webPort),
		SSHAddr: net.JoinHostPort(hostPart, sshPort),
	}, nil
}

// PingResponse matches GET /webapi/ping (spec §1).
type PingResponse struct {
	Auth              AuthenticationSettings `json:"auth"`
	Proxy             ProxySettings          `json:"proxy"`
	ServerVersion     string                 `json:"server_version"`
	MinClientVersion  string                 `json:"min_client_version"`
	AutoUpdate        AutoUpdateSettings     `json:"auto_update"`
	ClusterName       string                 `json:"cluster_name"`
	AutomaticUpgrades bool                   `json:"automatic_upgrades"`
	Edition           string                 `json:"edition"`
	FIPS              bool                   `json:"fips"`
}

type AutoUpdateSettings struct {
	ToolsVersion             string `json:"tools_version"`
	ToolsAutoUpdate          bool   `json:"tools_auto_update"`
	AgentVersion             string `json:"agent_version"`
	AgentAutoUpdate          bool   `json:"agent_auto_update"`
	AgentUpdateJitterSeconds int64  `json:"agent_update_jitter_seconds"`
}

type AuthenticationSettings struct {
	Type                    string              `json:"type"`
	SecondFactor            string              `json:"second_factor"`
	PreferredLocalMFA       string              `json:"preferred_local_mfa"`
	AllowPasswordless       bool                `json:"allow_passwordless"`
	AllowHeadless           bool                `json:"allow_headless"`
	Local                   *LocalSettings      `json:"local,omitempty"`
	OIDC                    *OIDCSettings       `json:"oidc,omitempty"`
	SAML                    *SAMLSettings       `json:"saml,omitempty"`
	Github                  *GithubSettings     `json:"github,omitempty"`
	OIDCs                   []OIDCSettings      `json:"oidcs,omitempty"`
	SAMLs                   []SAMLSettings      `json:"samls,omitempty"`
	Githubs                 []GithubSettings    `json:"githubs,omitempty"`
	Webauthn                *WebauthnSettings   `json:"webauthn,omitempty"`
	PrivateKeyPolicy        string              `json:"private_key_policy"`
	PIVSlot                 string              `json:"piv_slot"`
	PIVPinCacheTTL          time.Duration       `json:"piv_pin_cache_ttl"`
	DeviceTrust             DeviceTrustSettings `json:"device_trust"`
	HasMOTD                 bool                `json:"has_motd"`
	LoadAllCAs              bool                `json:"load_all_cas"`
	DefaultSessionTTL       string              `json:"default_session_ttl"`
	SignatureAlgorithmSuite string              `json:"signature_algorithm_suite"`
	Scopes                  string              `json:"scopes"`
}

type LocalSettings struct {
	Name string `json:"name"`
}

// Note: Go fields IssuerURL/SSO/EndpointURL lack JSON tags on the server (spec §1 & quirks §3).
type OIDCSettings struct {
	Name      string `json:"name"`
	Display   string `json:"display"`
	IssuerURL string `json:"IssuerURL"`
}

type SAMLSettings struct {
	Name                string `json:"name"`
	Display             string `json:"display"`
	SingleLogoutEnabled bool   `json:"singleLogoutEnabled"`
	SSO                 string `json:"SSO"`
}

type GithubSettings struct {
	Name        string `json:"name"`
	Display     string `json:"display"`
	EndpointURL string `json:"EndpointURL"`
}

type WebauthnSettings struct {
	RPID string `json:"rp_id"`
}

type DeviceTrustSettings struct {
	Disabled   bool `json:"disabled"`
	AutoEnroll bool `json:"auto_enroll"`
}

type ProxySettings struct {
	Kube              KubeProxySettings `json:"kube"`
	SSH               SSHProxySettings  `json:"ssh"`
	DB                DBProxySettings   `json:"db"`
	TLSRoutingEnabled bool              `json:"tls_routing_enabled"`
	ScopesEnabled     bool              `json:"scopes_enabled"`
	GroupID           string            `json:"group_id"`
}

type KubeProxySettings struct {
	Enabled    bool   `json:"enabled"`
	ListenAddr string `json:"listen_addr"`
	PublicAddr string `json:"public_addr"`
}

type SSHProxySettings struct {
	ListenAddr          string        `json:"listen_addr"`
	TunnelListenAddr    string        `json:"tunnel_listen_addr"`
	WebListenAddr       string        `json:"web_listen_addr"`
	PublicAddr          string        `json:"public_addr"`
	SSHPublicAddr       string        `json:"ssh_public_addr"`
	SSHTunnelPublicAddr string        `json:"ssh_tunnel_public_addr"`
	DialTimeout         time.Duration `json:"dial_timeout"`
}

type DBProxySettings struct {
	PostgresListenAddr string `json:"postgres_listen_addr"`
	PostgresPublicAddr string `json:"postgres_public_addr"`
	MySQLListenAddr    string `json:"mysql_listen_addr"`
	MySQLPublicAddr    string `json:"mysql_public_addr"`
	MongoListenAddr    string `json:"mongo_listen_addr"`
	MongoPublicAddr    string `json:"mongo_public_addr"`
}

type MOTDResponse struct {
	Text string `json:"Text"`
}

// MFAChallengeRequest is sent to POST /webapi/mfa/login/begin (spec §3.1, §3.3, §3.4, §3.5).
// Note: Password field tag is "pass" (quirks §3); for passwordless set Passwordless=true and omit User/Pass.
type MFAChallengeRequest struct {
	User                     string `json:"user,omitempty"`
	Pass                     string `json:"pass,omitempty"`
	Passwordless             bool   `json:"passwordless,omitempty"`
	BrowserMFATSHRedirectURL string `json:"browser_mfa_tsh_redirect_url,omitempty"`
}

// MFAAuthenticateChallenge is returned by POST /webapi/mfa/login/begin (spec §3.1–§3.5).
type MFAAuthenticateChallenge struct {
	WebauthnChallenge *WebAuthnCredentialAssertion `json:"webauthn_challenge"`
	TOTPChallenge     bool                         `json:"totp_challenge"`
	SSOChallenge      any                          `json:"sso_challenge"`
	BrowserChallenge  *BrowserMFAChallenge         `json:"browser_challenge"`
}

// BrowserMFAChallenge is returned inside MFAAuthenticateChallenge when Browser MFA is enabled (spec §3.5).
type BrowserMFAChallenge struct {
	RequestID string `json:"requestId"`
}

// BrowserMFAResponse is sent in AuthenticateSSHUserRequest.BrowserResponse (spec §3.5, quirks §3).
type BrowserMFAResponse struct {
	RequestID        string                    `json:"requestId"`
	WebAuthnResponse *WebAuthnAssertionResponse `json:"webauthnResponse"`
}

// WebAuthnCredentialAssertion matches the server JSON for webauthn_challenge (spec §3.3).
// Note: challenge and allowCredentials[].id are standard base64 from server (quirks §3).
type WebAuthnCredentialAssertion struct {
	PublicKey WebAuthnPublicKeyRequestOptions `json:"publicKey"`
}

type WebAuthnPublicKeyRequestOptions struct {
	Challenge        string                       `json:"challenge"`
	Timeout          int64                        `json:"timeout,omitempty"`
	RPID             string                       `json:"rpId"`
	AllowCredentials []WebAuthnCredentialDesc     `json:"allowCredentials,omitempty"`
	UserVerification string                       `json:"userVerification,omitempty"`
}

type WebAuthnCredentialDesc struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// WebAuthnAssertionResponse matches the client JSON for webauthn_challenge_response (spec §3.3, §3.4, §3.5).
// All binary fields are encoded as unpadded base64url (RawURLEncoding).
type WebAuthnAssertionResponse struct {
	ID         string                          `json:"id"`
	RawID      string                          `json:"rawId"`
	Type       string                          `json:"type"`
	Response   WebAuthnAuthenticatorAssertion  `json:"response"`
	Extensions map[string]any                  `json:"extensions,omitempty"`
}

type WebAuthnAuthenticatorAssertion struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// AuthenticateSSHUserRequest is sent to POST /webapi/mfa/login/finish.
// Note: RouteToCluster and KubernetesCluster have no JSON tags in Teleport (spec §3.1, quirks §3).
// User must not use omitempty because passwordless finish sends "user": "" (spec §3.4).
type AuthenticateSSHUserRequest struct {
	User                      string                     `json:"user"`
	Password                  string                     `json:"password,omitempty"`
	TOTPCode                  string                     `json:"totp_code,omitempty"`
	WebAuthnChallengeResponse *WebAuthnAssertionResponse `json:"webauthn_challenge_response,omitempty"`
	BrowserResponse           *BrowserMFAResponse        `json:"browser_response,omitempty"`
	SSHPubKey                 []byte                     `json:"ssh_pub_key,omitempty"`
	TLSPubKey                 []byte                     `json:"tls_pub_key,omitempty"`
	TTL                       time.Duration              `json:"ttl"`
	Compatibility             string                     `json:"compatibility,omitempty"`
	Scope                     string                     `json:"scope,omitempty"`
	RouteToCluster            string                     `json:"RouteToCluster,omitempty"`
	KubernetesCluster         string                     `json:"KubernetesCluster,omitempty"`
}

// CLILoginResponse is returned by /webapi/mfa/login/finish and decrypted SSO/Browser MFA callbacks.
type CLILoginResponse struct {
	Username                   string                     `json:"username"`
	Cert                       []byte                     `json:"cert"`
	TLSCert                    []byte                     `json:"tls_cert"`
	HostSigners                []HostSigner               `json:"host_signers"`
	SAMLSingleLogoutEnabled    bool                       `json:"samlSingleLogoutEnabled"`
	MFAToken                   string                     `json:"mfa_token"`
	ClientOptions              ClientOptions              `json:"client_options"`
	BrowserMFAWebAuthnResponse *WebAuthnAssertionResponse `json:"browser_mfa_webauthn_response,omitempty"`
}

type HostSigner struct {
	DomainName   string   `json:"domain_name"`
	CheckingKeys [][]byte `json:"checking_keys"`
	TLSCerts     [][]byte `json:"tls_certs"`
}

type ClientOptions struct {
	DefaultRelayAddr string `json:"default_relay_addr"`
}

// SSOLoginConsoleRequest is sent to POST /webapi/{oidc,saml,github}/login/console.
// Note: RouteToCluster, KubernetesCluster, PKCEVerifier use exact Go field names (quirks §3).
type SSOLoginConsoleRequest struct {
	RedirectURL       string        `json:"redirect_url"`
	SSHPubKey         []byte        `json:"ssh_pub_key,omitempty"`
	TLSPubKey         []byte        `json:"tls_pub_key,omitempty"`
	CertTTL           time.Duration `json:"cert_ttl"`
	ConnectorID       string        `json:"connector_id"`
	Compatibility     string        `json:"compatibility,omitempty"`
	Scope             string        `json:"scope,omitempty"`
	ClientVersion     string        `json:"client_version,omitempty"`
	RouteToCluster    string        `json:"RouteToCluster,omitempty"`
	KubernetesCluster string        `json:"KubernetesCluster,omitempty"`
	PKCEVerifier      string        `json:"PKCEVerifier,omitempty"`
}

type SSOLoginConsoleResponse struct {
	RedirectURL string `json:"redirect_url"`
	PostForm    []byte `json:"post_form,omitempty"`
}

type SealedResponse struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
}

// APIError represents an HTTP WebAPI error response.
type APIError struct {
	StatusCode int
	Message    string
	IsHTML     bool
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("server returned HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("server returned HTTP %d", e.StatusCode)
}
