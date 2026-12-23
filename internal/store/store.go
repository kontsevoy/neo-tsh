package store

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
	"golang.org/x/crypto/ssh"

	"neo-tsh/internal/protocol"
)

const (
	dirPerms     = 0o700
	keyFilePerms = 0o600
	pubFilePerms = 0o640
)

// Profile mirrors ~/.tsh/<proxy-host>.yaml (spec 02-capabilities §4).
type Profile struct {
	WebProxyAddr                  string        `yaml:"web_proxy_addr,omitempty"`
	SSHProxyAddr                  string        `yaml:"ssh_proxy_addr,omitempty"`
	KubeProxyAddr                 string        `yaml:"kube_proxy_addr,omitempty"`
	PostgresProxyAddr             string        `yaml:"postgres_proxy_addr,omitempty"`
	MySQLProxyAddr                string        `yaml:"mysql_proxy_addr,omitempty"`
	Username                      string        `yaml:"user,omitempty"`
	Cluster                       string        `yaml:"cluster,omitempty"`
	Dir                           string        `yaml:"dir"`
	TLSRoutingEnabled             bool          `yaml:"tls_routing_enabled"`
	TLSRoutingConnUpgradeRequired bool          `yaml:"tls_routing_conn_upgrade_required,omitempty"`
	AuthConnector                 string        `yaml:"auth_connector,omitempty"`
	LoadAllCAs                    bool          `yaml:"load_all_cas,omitempty"`
	MFAMode                       string        `yaml:"mfa_mode,omitempty"`
	PrivateKeyPolicy              string        `yaml:"private_key_policy"`
	PIVSlot                       string        `yaml:"piv_slot"`
	PIVPinCacheTTL                time.Duration `yaml:"piv_pin_cache_ttl"`
	MissingClusterDetails         bool          `yaml:"missingclusterdetails"`
	SSHDialTimeout                time.Duration `yaml:"ssh_dial_timeout,omitempty"`
	SSOHost                       string        `yaml:"sso_host,omitempty"`
	ActiveRequests                []string      `yaml:"active_requests,omitempty"`
}

// Store manages local Teleport credentials and profiles in a ~/.tsh-compatible directory.
type Store struct {
	HomeDir string
}

// DefaultHomeDir resolves TELEPORT_HOME or ~/.tsh.
func DefaultHomeDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("TELEPORT_HOME")); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".tsh"), nil
}

// Open opens (or prepares) a credential store rooted at homeDir.
func Open(homeDir string) (*Store, error) {
	if homeDir == "" {
		var err error
		homeDir, err = DefaultHomeDir()
		if err != nil {
			return nil, err
		}
	}
	return &Store{HomeDir: homeDir}, nil
}

// SaveLoginInput holds all material needed to persist an authenticated session.
type SaveLoginInput struct {
	Proxy          *protocol.ProxyAddress
	Ping           *protocol.PingResponse
	Keys           *protocol.KeyPair
	Response       *protocol.CLILoginResponse
	Validated      *protocol.ValidatedLogin
	SelectedCluster string
	AuthConnector  string
	MFAMode        string
	ActiveRequests []string
}

// SavedPaths lists key artifact paths written during SaveLogin.
type SavedPaths struct {
	HomeDir     string
	ProfileYAML string
	TLSCert     string
	TLSKey      string
	SSHKey      string
	SSHCert     string
	KnownHosts  string
	CAPath      string
}

// SaveLogin atomically persists profile, private keys (0600), certificates, Host CAs,
// and known_hosts entries in ~/.tsh-compatible layout.
func (s *Store) SaveLogin(in SaveLoginInput) (*SavedPaths, error) {
	proxyHost := in.Proxy.Host
	user := in.Validated.Username
	cluster := in.SelectedCluster
	if cluster == "" {
		cluster = in.Validated.X509.RouteToCluster
	}
	if cluster == "" {
		cluster = in.Validated.X509.TeleportCluster
	}
	if cluster == "" && in.Ping != nil {
		cluster = in.Ping.ClusterName
	}

	keysProxyDir := filepath.Join(s.HomeDir, "keys", proxyHost)
	sshCertDir := filepath.Join(keysProxyDir, user+"-ssh")
	casDir := filepath.Join(keysProxyDir, "cas")

	for _, dir := range []string{s.HomeDir, filepath.Join(s.HomeDir, "keys"), keysProxyDir, sshCertDir, casDir} {
		if err := os.MkdirAll(dir, dirPerms); err != nil {
			return nil, fmt.Errorf("create state directory %s: %w", dir, err)
		}
		_ = os.Chmod(dir, dirPerms)
	}

	paths := &SavedPaths{
		HomeDir:     s.HomeDir,
		ProfileYAML: filepath.Join(s.HomeDir, proxyHost+".yaml"),
		SSHKey:      filepath.Join(keysProxyDir, user),
		TLSCert:     filepath.Join(keysProxyDir, user+".crt"),
		TLSKey:      filepath.Join(keysProxyDir, user+".key"),
		SSHCert:     filepath.Join(sshCertDir, cluster+"-cert.pub"),
		KnownHosts:  filepath.Join(s.HomeDir, "known_hosts"),
		CAPath:      filepath.Join(casDir, cluster+".pem"),
	}

	// Write private keys with 0600 permissions atomically.
	if len(in.Keys.SSHPrivateKeyPEM) > 0 {
		if err := writeFileAtomic(paths.SSHKey, in.Keys.SSHPrivateKeyPEM, keyFilePerms); err != nil {
			return nil, fmt.Errorf("write SSH private key: %w", err)
		}
	}
	if len(in.Keys.SSHPublicKeyAuth) > 0 {
		if err := writeFileAtomic(filepath.Join(keysProxyDir, user+".pub"), in.Keys.SSHPublicKeyAuth, pubFilePerms); err != nil {
			return nil, fmt.Errorf("write SSH public key: %w", err)
		}
	}
	if len(in.Keys.TLSPrivateKeyPEM) > 0 {
		if err := writeFileAtomic(paths.TLSKey, in.Keys.TLSPrivateKeyPEM, keyFilePerms); err != nil {
			return nil, fmt.Errorf("write TLS private key: %w", err)
		}
	}
	if len(in.Response.TLSCert) > 0 {
		if err := writeFileAtomic(paths.TLSCert, in.Response.TLSCert, keyFilePerms); err != nil {
			return nil, fmt.Errorf("write TLS certificate: %w", err)
		}
	}
	if len(in.Response.Cert) > 0 {
		certData := ensureTrailingNewline(in.Response.Cert)
		if err := writeFileAtomic(paths.SSHCert, certData, pubFilePerms); err != nil {
			return nil, fmt.Errorf("write SSH certificate: %w", err)
		}
	}

	// Write per-cluster TLS Host CA PEMs and legacy concatenated certs.pem (spec 02 §4).
	var allCAs bytes.Buffer
	var khLines []string
	for _, hs := range in.Validated.HostSigners {
		var clusterCAs bytes.Buffer
		for _, caPEM := range hs.TLSCerts {
			caNorm := ensureTrailingNewline(caPEM)
			clusterCAs.Write(caNorm)
			allCAs.Write(caNorm)
		}
		if clusterCAs.Len() > 0 && hs.DomainName != "" {
			caFile := filepath.Join(casDir, hs.DomainName+".pem")
			if err := writeFileAtomic(caFile, clusterCAs.Bytes(), pubFilePerms); err != nil {
				return nil, fmt.Errorf("write Host CA for %q: %w", hs.DomainName, err)
			}
		}
		for _, chk := range hs.CheckingKeys {
			keyStr := strings.TrimSpace(string(chk))
			if keyStr == "" {
				continue
			}
			// Format: @cert-authority <proxyHost>,<cluster>,*.<cluster> <key> type=host
			hosts := buildKnownHostPatterns(proxyHost, hs.DomainName)
			khLines = append(khLines, fmt.Sprintf("@cert-authority %s %s type=host", hosts, keyStr))
		}
	}
	if allCAs.Len() > 0 {
		if err := writeFileAtomic(filepath.Join(keysProxyDir, "certs.pem"), allCAs.Bytes(), pubFilePerms); err != nil {
			return nil, fmt.Errorf("write certs.pem: %w", err)
		}
	}

	// Update known_hosts with flock to prevent concurrent corruption (spec 02 §2).
	if len(khLines) > 0 {
		if err := s.upsertKnownHosts(proxyHost, khLines); err != nil {
			return nil, fmt.Errorf("update known_hosts: %w", err)
		}
	}

	// Build and write profile YAML.
	webAddr := in.Proxy.WebAddr
	sshAddr := webAddr
	kubeAddr := webAddr
	pgAddr := webAddr
	mysqlAddr := webAddr
	var dialTimeout time.Duration
	var loadAllCAs bool
	var pkp string
	if in.Ping != nil {
		if in.Ping.Proxy.SSH.DialTimeout > 0 {
			dialTimeout = in.Ping.Proxy.SSH.DialTimeout
		}
		loadAllCAs = in.Ping.Auth.LoadAllCAs
		if in.Ping.Auth.PrivateKeyPolicy != "" && in.Ping.Auth.PrivateKeyPolicy != "none" {
			pkp = in.Ping.Auth.PrivateKeyPolicy
		}
	}
	if dialTimeout == 0 {
		dialTimeout = 30 * time.Second
	}

	mfaMode := in.MFAMode
	if mfaMode == "" {
		mfaMode = "auto"
	}

	prof := Profile{
		WebProxyAddr:      webAddr,
		SSHProxyAddr:      sshAddr,
		KubeProxyAddr:     kubeAddr,
		PostgresProxyAddr: pgAddr,
		MySQLProxyAddr:    mysqlAddr,
		Username:          user,
		Cluster:           cluster,
		TLSRoutingEnabled: true,
		AuthConnector:     in.AuthConnector,
		LoadAllCAs:        loadAllCAs,
		MFAMode:           mfaMode,
		PrivateKeyPolicy:  pkp,
		SSHDialTimeout:    dialTimeout,
		ActiveRequests:    in.ActiveRequests,
	}

	yamlBytes, err := yaml.Marshal(&prof)
	if err != nil {
		return nil, fmt.Errorf("encode profile YAML: %w", err)
	}
	if err := writeFileAtomic(paths.ProfileYAML, yamlBytes, pubFilePerms); err != nil {
		return nil, fmt.Errorf("write profile %s: %w", paths.ProfileYAML, err)
	}

	// Set current-profile.
	if err := writeFileAtomic(filepath.Join(s.HomeDir, "current-profile"), []byte(proxyHost+"\n"), pubFilePerms); err != nil {
		return nil, fmt.Errorf("write current-profile: %w", err)
	}

	return paths, nil
}

// ActiveSession holds a loaded and validated local credential session.
type ActiveSession struct {
	ProxyHost  string
	Profile    *Profile
	Keys       *protocol.KeyPair
	ClientCert tls.Certificate
	X509       *protocol.ParsedX509Identity
	SSH        *protocol.ParsedSSHCert
	TLSCertPEM []byte
	SSHCertRaw []byte
	HostCAs    [][]byte
	SSHHostCAs []ssh.PublicKey
	Paths      *SavedPaths
}

// CurrentProfileName reads ~/.tsh/current-profile (empty if not logged in).
func (s *Store) CurrentProfileName() (string, error) {
	b, err := os.ReadFile(filepath.Join(s.HomeDir, "current-profile"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// LoadProfile reads <proxyHost>.yaml.
func (s *Store) LoadProfile(proxyHost string) (*Profile, error) {
	b, err := os.ReadFile(filepath.Join(s.HomeDir, proxyHost+".yaml"))
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parse profile %s.yaml: %w", proxyHost, err)
	}
	return &p, nil
}

// ListProfiles returns all proxy profile names stored in HomeDir.
func (s *Store) ListProfiles() ([]string, error) {
	entries, err := os.ReadDir(s.HomeDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".yaml") {
			names = append(names, strings.TrimSuffix(e.Name(), ".yaml"))
		}
	}
	sort.Strings(names)
	return names, nil
}

// LoadSession loads and strictly validates stored credentials for proxyHost (or current profile if empty).
// Fails closed if certs are missing, corrupted, mismatched with keys, expired, or missing Host CAs.
func (s *Store) LoadSession(proxyHost string, now time.Time) (*ActiveSession, error) {
	if proxyHost == "" {
		var err error
		proxyHost, err = s.CurrentProfileName()
		if err != nil || proxyHost == "" {
			return nil, os.ErrNotExist
		}
	}

	prof, err := s.LoadProfile(proxyHost)
	if err != nil {
		return nil, err
	}
	if prof.Username == "" {
		return nil, fmt.Errorf("profile %q has no username", proxyHost)
	}

	keysDir := filepath.Join(s.HomeDir, "keys", proxyHost)
	sshKeyPath := filepath.Join(keysDir, prof.Username)
	tlsKeyPath := filepath.Join(keysDir, prof.Username+".key")
	tlsCertPath := filepath.Join(keysDir, prof.Username+".crt")
	if _, err := os.Stat(tlsCertPath); errors.Is(err, os.ErrNotExist) {
		// Fallback to legacy v16 filename (spec 02 §4).
		legacy := filepath.Join(keysDir, prof.Username+"-x509.pem")
		if _, err2 := os.Stat(legacy); err2 == nil {
			tlsCertPath = legacy
		}
	}

	sshKeyPEM, _ := os.ReadFile(sshKeyPath)
	tlsKeyPEM, err := os.ReadFile(tlsKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read TLS private key: %w", err)
	}
	tlsCertPEM, err := os.ReadFile(tlsCertPath)
	if err != nil {
		return nil, fmt.Errorf("read TLS certificate: %w", err)
	}

	kp, err := protocol.LoadKeyPair(sshKeyPEM, tlsKeyPEM)
	if err != nil {
		return nil, err
	}

	x509ID, err := protocol.ParseX509UserCert(tlsCertPEM)
	if err != nil {
		return nil, err
	}
	if err := protocol.ValidateX509Identity(x509ID, kp.TLSPublicKey, prof.Username, prof.Cluster, now); err != nil {
		return nil, err
	}

	clientCert, err := tls.X509KeyPair(tlsCertPEM, tlsKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("TLS cert/key pair mismatch: %w", err)
	}

	cluster := prof.Cluster
	if cluster == "" {
		cluster = x509ID.TeleportCluster
	}

	var sshCert *protocol.ParsedSSHCert
	var sshCertRaw []byte
	sshCertPath := filepath.Join(keysDir, prof.Username+"-ssh", cluster+"-cert.pub")
	if b, err := os.ReadFile(sshCertPath); err == nil {
		sshCertRaw = b
		parsed, err := protocol.ParseSSHUserCert(b)
		if err != nil {
			return nil, fmt.Errorf("corrupted SSH certificate: %w", err)
		}
		if err := protocol.ValidateSSHCert(parsed, kp.SSHPublicKey, prof.Username, now); err != nil {
			return nil, err
		}
		sshCert = parsed
	}

	// Load Host CAs: prefer cas/<cluster>.pem, fallback to certs.pem (spec 02 §4).
	var hostCAs [][]byte
	caPath := filepath.Join(keysDir, "cas", cluster+".pem")
	if b, err := os.ReadFile(caPath); err == nil && len(bytes.TrimSpace(b)) > 0 {
		hostCAs = append(hostCAs, b)
	}
	if len(hostCAs) == 0 {
		certsPath := filepath.Join(keysDir, "certs.pem")
		if b, err := os.ReadFile(certsPath); err == nil && len(bytes.TrimSpace(b)) > 0 {
			hostCAs = append(hostCAs, b)
			caPath = certsPath
		}
	}
	if len(hostCAs) == 0 {
		return nil, fmt.Errorf("missing trusted Host CA certificates for cluster %q", cluster)
	}

	sshHostCAs := s.loadSSHHostCAs(proxyHost, cluster)

	return &ActiveSession{
		ProxyHost:  proxyHost,
		Profile:    prof,
		Keys:       kp,
		ClientCert: clientCert,
		X509:       x509ID,
		SSH:        sshCert,
		TLSCertPEM: tlsCertPEM,
		SSHCertRaw: sshCertRaw,
		HostCAs:    hostCAs,
		SSHHostCAs: sshHostCAs,
		Paths: &SavedPaths{
			HomeDir:     s.HomeDir,
			ProfileYAML: filepath.Join(s.HomeDir, proxyHost+".yaml"),
			SSHKey:      sshKeyPath,
			TLSKey:      tlsKeyPath,
			TLSCert:     tlsCertPath,
			SSHCert:     sshCertPath,
			KnownHosts:  filepath.Join(s.HomeDir, "known_hosts"),
			CAPath:      caPath,
		},
	}, nil
}

// ProfileInspection describes the full state of a stored profile (valid, expired, or invalid).
type ProfileInspection struct {
	ProxyHost string
	Active    bool
	Valid     bool
	Expired   bool
	Err       error
	Profile   *Profile
	X509      *protocol.ParsedX509Identity
	SSH       *protocol.ParsedSSHCert
	Paths     *SavedPaths
}

// InspectProfile inspects a stored profile without failing early on expiry so status
// can still show who was logged in and when the session expired.
func (s *Store) InspectProfile(proxyHost string, activeName string, now time.Time) *ProfileInspection {
	out := &ProfileInspection{
		ProxyHost: proxyHost,
		Active:    proxyHost == activeName,
	}

	sess, err := s.LoadSession(proxyHost, now)
	if err == nil {
		out.Valid = true
		out.Profile = sess.Profile
		out.X509 = sess.X509
		out.SSH = sess.SSH
		out.Paths = sess.Paths
		return out
	}

	out.Err = err
	prof, profErr := s.LoadProfile(proxyHost)
	if profErr != nil {
		return out
	}
	out.Profile = prof

	keysDir := filepath.Join(s.HomeDir, "keys", proxyHost)
	tlsCertPath := filepath.Join(keysDir, prof.Username+".crt")
	if _, statErr := os.Stat(tlsCertPath); errors.Is(statErr, os.ErrNotExist) {
		legacy := filepath.Join(keysDir, prof.Username+"-x509.pem")
		if _, statErr2 := os.Stat(legacy); statErr2 == nil {
			tlsCertPath = legacy
		}
	}
	if certPEM, readErr := os.ReadFile(tlsCertPath); readErr == nil {
		if x509ID, parseErr := protocol.ParseX509UserCert(certPEM); parseErr == nil {
			out.X509 = x509ID
			if !now.Add(protocol.CertExpiryBuffer).Before(x509ID.NotAfter) {
				out.Expired = true
			}
		}
	}

	cluster := prof.Cluster
	if cluster == "" && out.X509 != nil {
		cluster = out.X509.TeleportCluster
	}
	sshCertPath := filepath.Join(keysDir, prof.Username+"-ssh", cluster+"-cert.pub")
	if sshRaw, readErr := os.ReadFile(sshCertPath); readErr == nil {
		if parsed, parseErr := protocol.ParseSSHUserCert(sshRaw); parseErr == nil {
			out.SSH = parsed
			if !now.Add(protocol.CertExpiryBuffer).Before(parsed.ValidBefore) {
				out.Expired = true
			}
		}
	}

	out.Paths = &SavedPaths{
		HomeDir:     s.HomeDir,
		ProfileYAML: filepath.Join(s.HomeDir, proxyHost+".yaml"),
		SSHKey:      filepath.Join(keysDir, prof.Username),
		TLSKey:      filepath.Join(keysDir, prof.Username+".key"),
		TLSCert:     tlsCertPath,
		SSHCert:     sshCertPath,
		KnownHosts:  filepath.Join(s.HomeDir, "known_hosts"),
		CAPath:      filepath.Join(keysDir, "cas", cluster+".pem"),
	}
	return out
}

// RemovedProfile describes one profile/user cleared during Logout.
type RemovedProfile struct {
	ProxyHost string
	ProxyAddr string
	Username  string
	Cluster   string
}

// LogoutResult summarizes everything removed by Logout.
type LogoutResult struct {
	Removed           []RemovedProfile
	RemainingProfiles []string
	RemovedAgentKeys  int
}

// Logout removes stored private keys, certificates, CAs, profile YAML, and known_hosts entries.
// If proxyHost is non-empty, logs out only that proxy (optionally scoped to user).
// If proxyHost is empty, logs out all profiles (matching tsh logout behavior).
func (s *Store) Logout(proxyHost, userFilter string) (*LogoutResult, error) {
	res := &LogoutResult{}

	profiles, err := s.ListProfiles()
	if err != nil {
		return nil, err
	}

	// Also check if keys/ has orphaned proxy directories without a .yaml file.
	var targets []string
	if proxyHost != "" {
		targets = []string{proxyHost}
	} else {
		seen := make(map[string]bool)
		for _, p := range profiles {
			seen[p] = true
			targets = append(targets, p)
		}
		if entries, err := os.ReadDir(filepath.Join(s.HomeDir, "keys")); err == nil {
			for _, e := range entries {
				if e.IsDir() && !seen[e.Name()] {
					seen[e.Name()] = true
					targets = append(targets, e.Name())
				}
			}
		}
		sort.Strings(targets)
	}

	for _, target := range targets {
		prof, profErr := s.LoadProfile(target)
		keysDir := filepath.Join(s.HomeDir, "keys", target)
		_, keysErr := os.Stat(keysDir)
		if profErr != nil && keysErr != nil {
			continue
		}

		username := userFilter
		cluster := ""
		webAddr := target
		if prof != nil {
			if username == "" {
				username = prof.Username
			}
			cluster = prof.Cluster
			if prof.WebProxyAddr != "" {
				webAddr = prof.WebProxyAddr
			}
		}

		// If userFilter was explicitly passed and doesn't match profile, still clean user files if present.
		if userFilter != "" && prof != nil && prof.Username != "" && prof.Username != userFilter {
			// Remove only that user's key artifacts under keys/<target>/.
			removedAny := removeUserFiles(keysDir, userFilter)
			if removedAny {
				res.Removed = append(res.Removed, RemovedProfile{
					ProxyHost: target,
					ProxyAddr: webAddr,
					Username:  userFilter,
					Cluster:   cluster,
				})
			}
			continue
		}

		// Remove SSH keys from ssh-agent if present.
		if username != "" {
			if pubBytes, err := os.ReadFile(filepath.Join(keysDir, username+".pub")); err == nil {
				res.RemovedAgentKeys += RemoveKeyFromAgent(pubBytes)
			}
		}

		// Remove entire proxy keys directory and profile YAML.
		_ = os.RemoveAll(keysDir)
		_ = os.Remove(filepath.Join(s.HomeDir, target+".yaml"))
		_ = s.removeKnownHostsForProxy(target, cluster)

		res.Removed = append(res.Removed, RemovedProfile{
			ProxyHost: target,
			ProxyAddr: webAddr,
			Username:  username,
			Cluster:   cluster,
		})
	}

	// Update or remove current-profile.
	remaining, _ := s.ListProfiles()
	res.RemainingProfiles = remaining
	current, _ := s.CurrentProfileName()

	stillValid := false
	for _, r := range remaining {
		if r == current {
			stillValid = true
			break
		}
	}
	if !stillValid {
		if len(remaining) == 0 {
			_ = os.Remove(filepath.Join(s.HomeDir, "current-profile"))
		} else {
			_ = writeFileAtomic(filepath.Join(s.HomeDir, "current-profile"), []byte(remaining[0]+"\n"), pubFilePerms)
		}
	}

	return res, nil
}

func removeUserFiles(keysDir, user string) bool {
	removed := false
	candidates := []string{
		filepath.Join(keysDir, user),
		filepath.Join(keysDir, user+".pub"),
		filepath.Join(keysDir, user+".key"),
		filepath.Join(keysDir, user+".crt"),
		filepath.Join(keysDir, user+"-x509.pem"),
		filepath.Join(keysDir, user+"-ssh"),
		filepath.Join(keysDir, user+"-kube"),
		filepath.Join(keysDir, user+"-db"),
		filepath.Join(keysDir, user+"-app"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			if os.RemoveAll(p) == nil {
				removed = true
			}
		}
	}
	return removed
}

func (s *Store) upsertKnownHosts(proxyHost string, newLines []string) error {
	khPath := filepath.Join(s.HomeDir, "known_hosts")
	lockPath := khPath + ".lock"
	return withFileLock(lockPath, func() error {
		existing, _ := os.ReadFile(khPath)
		var kept []string
		for _, line := range strings.Split(string(existing), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			// Replace existing entries for the same proxyHost to keep file clean.
			if knownHostMatchesProxy(trimmed, proxyHost) {
				continue
			}
			kept = append(kept, trimmed)
		}
		seen := make(map[string]bool, len(kept)+len(newLines))
		var final []string
		for _, l := range append(kept, newLines...) {
			if !seen[l] {
				seen[l] = true
				final = append(final, l)
			}
		}
		content := strings.Join(final, "\n") + "\n"
		return writeFileAtomic(khPath, []byte(content), keyFilePerms)
	})
}

func (s *Store) removeKnownHostsForProxy(proxyHost, cluster string) error {
	khPath := filepath.Join(s.HomeDir, "known_hosts")
	if _, err := os.Stat(khPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lockPath := khPath + ".lock"
	return withFileLock(lockPath, func() error {
		existing, err := os.ReadFile(khPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		var kept []string
		for _, line := range strings.Split(string(existing), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if knownHostMatchesProxy(trimmed, proxyHost) || (cluster != "" && knownHostMatchesProxy(trimmed, cluster)) {
				continue
			}
			kept = append(kept, trimmed)
		}
		if len(kept) == 0 {
			_ = os.Remove(khPath)
			return nil
		}
		return writeFileAtomic(khPath, []byte(strings.Join(kept, "\n")+"\n"), keyFilePerms)
	})
}

func knownHostMatchesProxy(line, token string) bool {
	if token == "" {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "@cert-authority" {
		return false
	}
	for _, h := range strings.Split(fields[1], ",") {
		if h == token || h == "*."+token {
			return true
		}
	}
	return false
}

// loadSSHHostCAs parses @cert-authority lines from known_hosts matching proxyHost or cluster.
func (s *Store) loadSSHHostCAs(proxyHost, cluster string) []ssh.PublicKey {
	raw, err := os.ReadFile(filepath.Join(s.HomeDir, "known_hosts"))
	if err != nil {
		return nil
	}
	var keys []ssh.PublicKey
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || !strings.HasPrefix(trimmed, "@cert-authority ") {
			continue
		}
		if !knownHostMatchesProxy(trimmed, proxyHost) && (cluster == "" || !knownHostMatchesProxy(trimmed, cluster)) {
			continue
		}
		// Format: @cert-authority <hosts> <key-type> <base64-key> [comment]
		fields := strings.Fields(trimmed)
		if len(fields) < 4 {
			continue
		}
		keyLine := fields[2] + " " + fields[3]
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
		if err != nil {
			continue
		}
		fp := ssh.FingerprintSHA256(pub)
		if !seen[fp] {
			seen[fp] = true
			keys = append(keys, pub)
		}
	}
	return keys
}

// buildKnownHostPatterns formats the 3-entry host pattern list expected by official tsh:
// <proxyHost>,<cluster>,*.<cluster>. Do NOT deduplicate proxyHost and cluster when equal;
// tsh parses the host list positionally and fails SSH host verification without all 3 entries.
func buildKnownHostPatterns(proxyHost, cluster string) string {
	var parts []string
	if proxyHost != "" {
		parts = append(parts, proxyHost)
	}
	if cluster != "" {
		parts = append(parts, cluster, "*."+cluster)
	}
	return strings.Join(parts, ",")
}

func withFileLock(lockPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(lockPath), dirPerms); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, keyFilePerms)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerms); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".neo-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureTrailingNewline(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return b
	}
	out := make([]byte, len(b)+1)
	copy(out, b)
	out[len(b)] = '\n'
	return out
}
