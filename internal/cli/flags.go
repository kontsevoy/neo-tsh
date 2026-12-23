package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"neo-tsh/internal/ui"
)

const Version = "0.2.0-neo"

// Options holds all parsed CLI arguments for neo-tsh (login, logout, ssh, headless).
type Options struct {
	Command  string // "login", "logout", "ssh", "headless", "version", "help"
	ShowHelp bool

	// Global flags (shared across subcommands)
	Login                 string
	Proxy                 string
	Relay                 string
	User                  string
	TTLMinutes            int
	TTLDuration           time.Duration
	TTLSet                bool
	Identity              string
	CertFormat            string
	Insecure              bool
	Auth                  string
	SkipVersionCheck      bool
	Debug                 bool
	AddKeysToAgent        string
	EnableEscapeSequences bool
	BindAddr              string
	Callback              string
	MFAMode               string
	Headless              bool
	MLock                 string
	PIVSlot               string
	JumpHost              string

	// Login-only flags
	Out              string
	Format           string
	Overwrite        bool
	Force            bool
	RequestRoles     []string
	RequestReason    string
	RequestReviewers []string
	RequestNoWait    bool
	RequestID        string
	Scope            string
	ScopeSet         bool
	Browser          string
	KubeCluster      string
	Verbose          bool

	// SSH-only flags
	SSHPort           int
	ForwardAgent      bool
	Forwards          []string // -L
	DynamicForwards   []string // -D (unsupported in v1)
	RemoteForwards    []string // -R (unsupported in v1)
	LocalExec         bool     // --local (unsupported in v1)
	TTY               bool     // -t / --[no-]tty
	TTYSet            bool
	NoRemoteExec      bool     // -N
	SSHOptions        []string // -o (unsupported in v1)
	X11Untrusted      bool     // -X (unsupported in v1)
	X11Trusted        bool     // -Y (unsupported in v1)
	X11Timeout        string
	Invite            []string // --invite (unsupported in v1)
	SessionReason     string   // --reason (unsupported in v1)
	ParticipantReq    bool     // --participant-req (unsupported in v1)
	RequestMode       string   // --request-mode
	DisableAccessReq  bool     // --disable-access-request
	LogDir            string   // --log-dir (unsupported in v1)
	NoResume          bool     // --no-resume
	Relogin           bool     // --relogin
	ForkAfterAuth     bool     // -f (unsupported in v1)

	// Status-only flags
	StatusFormat     string
	StatusClientOnly bool

	// LS-only flags
	LSFormat string
	LSSearch string
	LSQuery  string
	LSAll    bool
	LSLabels string

	// Positional arguments
	Cluster           string   // login [<cluster>] or ssh -c/--cluster
	SSHTarget         string   // ssh <[user@]host>
	SSHCommand        []string // ssh [<command>...]
	HeadlessAction    string   // headless <approve|deny>
	HeadlessRequestID string   // headless <approve|deny> <request-id>
}

type flagKind int

const (
	flagString flagKind = iota
	flagBool
	flagStringSlice
)

type flagScope int

const (
	scopeGlobal flagScope = iota
	scopeLoginOnly
	scopeSSHOnly
	scopeStatusOnly
	scopeLSOnly
	scopeLoginStatusLS
	scopeSSHOrLS
)

type flagSpec struct {
	Group       string
	Short       string
	Long        string
	Kind        flagKind
	Scope       flagScope
	Negatable   bool
	ValueHint   string
	Default     string
	EnvVar      string
	Description string
	Unsupported bool
	Set         func(opts *Options, val string, boolVal bool) error
}

func defaultOptions() *Options {
	return &Options{
		Login:                 os.Getenv("TELEPORT_LOGIN"),
		Proxy:                 os.Getenv("TELEPORT_PROXY"),
		Relay:                 os.Getenv("TELEPORT_RELAY"),
		User:                  os.Getenv("TELEPORT_USER"),
		Identity:              os.Getenv("TELEPORT_IDENTITY_FILE"),
		Auth:                  os.Getenv("TELEPORT_AUTH"),
		AddKeysToAgent:        envOrDefault("TELEPORT_ADD_KEYS_TO_AGENT", "auto"),
		EnableEscapeSequences: true,
		BindAddr:              os.Getenv("TELEPORT_LOGIN_BIND_ADDR"),
		MFAMode:               envOrDefault("TELEPORT_MFA_MODE", "auto"),
		Headless:              parseEnvBool("TELEPORT_HEADLESS"),
		MLock:                 envOrDefault("TELEPORT_MLOCK_MODE", "auto"),
		PIVSlot:               os.Getenv("TELEPORT_PIV_SLOT"),
		Format:                "file",
		StatusFormat:          "text",
		LSFormat:              "text",
		RequestMode:           envOrDefault("TELEPORT_REQUEST_MODE", "resource"),
		NoResume:              parseEnvBool("TELEPORT_NO_RESUME"),
	}
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func parseEnvBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func allFlagSpecs() []flagSpec {
	return []flagSpec{
		// --- Connection & Identity ---
		{
			Group:       "Connection & Identity",
			Long:        "proxy",
			Kind:        flagString,
			ValueHint:   "PROXY",
			EnvVar:      "TELEPORT_PROXY",
			Description: "Teleport proxy address (host[:https_port[,ssh_port]]).",
			Set:         func(o *Options, v string, _ bool) error { o.Proxy = v; return nil },
		},
		{
			Group:       "Connection & Identity",
			Long:        "user",
			Kind:        flagString,
			ValueHint:   "USER",
			EnvVar:      "TELEPORT_USER",
			Description: "Teleport user; defaults to current local OS user.",
			Set:         func(o *Options, v string, _ bool) error { o.User = v; return nil },
		},
		{
			Group:       "Connection & Identity",
			Short:       "l",
			Long:        "login",
			Kind:        flagString,
			ValueHint:   "LOGIN",
			EnvVar:      "TELEPORT_LOGIN",
			Description: "Remote host OS login.",
			Set:         func(o *Options, v string, _ bool) error { o.Login = v; return nil },
		},
		{
			Group:       "Connection & Identity",
			Long:        "auth",
			Kind:        flagString,
			ValueHint:   "AUTH",
			EnvVar:      "TELEPORT_AUTH",
			Description: "Authentication connector (local, passwordless, headless, oidc, saml, github, or custom).",
			Set:         func(o *Options, v string, _ bool) error { o.Auth = v; return nil },
		},
		{
			Group:       "Connection & Identity",
			Long:        "ttl",
			Kind:        flagString,
			ValueHint:   "TTL",
			Description: "Minutes to live for the session certificate (e.g. 60 or 2h).",
			Set: func(o *Options, v string, _ bool) error {
				if mins, err := strconv.Atoi(v); err == nil {
					if mins <= 0 {
						return fmt.Errorf("--ttl must be a positive number of minutes")
					}
					o.TTLMinutes = mins
					o.TTLDuration = time.Duration(mins) * time.Minute
					o.TTLSet = true
					return nil
				}
				d, err := time.ParseDuration(v)
				if err != nil || d <= 0 {
					return fmt.Errorf("invalid --ttl value %q (expected positive minutes or Go duration)", v)
				}
				o.TTLDuration = d
				o.TTLMinutes = int(d.Minutes())
				o.TTLSet = true
				return nil
			},
		},
		{
			Group:       "Connection & Identity",
			Long:        "force",
			Kind:        flagBool,
			Scope:       scopeLoginOnly,
			Negatable:   true,
			Description: "Force re-authentication even if the current session is still valid.",
			Set:         func(o *Options, _ string, b bool) error { o.Force = b; return nil },
		},
		{
			Group:       "Connection & Identity",
			Long:        "insecure",
			Kind:        flagBool,
			Negatable:   true,
			Description: "Skip proxy web TLS certificate verification. Use only in test environments.",
			Set:         func(o *Options, _ string, b bool) error { o.Insecure = b; return nil },
		},
		{
			Group:       "Connection & Identity",
			Long:        "kube-cluster",
			Kind:        flagString,
			Scope:       scopeLoginOnly,
			ValueHint:   "KUBE-CLUSTER",
			Description: "Name of the Kubernetes cluster to include in the issued certificate.",
			Set:         func(o *Options, v string, _ bool) error { o.KubeCluster = v; return nil },
		},

		// --- SSH Session & Forwarding ---
		{
			Group:       "SSH Session & Forwarding",
			Short:       "p",
			Long:        "port",
			Kind:        flagString,
			Scope:       scopeSSHOnly,
			ValueHint:   "PORT",
			Description: "SSH port on the remote host (0 lets Proxy resolve node's default port).",
			Set: func(o *Options, v string, _ bool) error {
				p, err := strconv.Atoi(v)
				if err != nil || p < 0 || p > 65535 {
					return fmt.Errorf("invalid --port value %q", v)
				}
				o.SSHPort = p
				return nil
			},
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "c",
			Long:        "cluster",
			Kind:        flagString,
			Scope:       scopeSSHOrLS,
			ValueHint:   "CLUSTER",
			Description: "Specify the Teleport cluster to connect to.",
			Set:         func(o *Options, v string, _ bool) error { o.Cluster = v; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "t",
			Long:        "tty",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Description: "Force pseudo-terminal (PTY) allocation.",
			Set:         func(o *Options, _ string, b bool) error { o.TTY = b; o.TTYSet = true; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "N",
			Long:        "no-remote-exec",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Description: "Do not execute a remote command (useful with -L port forwarding).",
			Set:         func(o *Options, _ string, b bool) error { o.NoRemoteExec = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "L",
			Long:        "forward",
			Kind:        flagStringSlice,
			Scope:       scopeSSHOnly,
			ValueHint:   "SPEC",
			Description: "Forward local loopback port to remote host ([bind:]local_port:target_host:target_port).",
			Set:         func(o *Options, v string, _ bool) error { o.Forwards = append(o.Forwards, v); return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "A",
			Long:        "forward-agent",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Description: "Forward local SSH agent ($SSH_AUTH_SOCK) to the target node.",
			Set:         func(o *Options, _ string, b bool) error { o.ForwardAgent = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "D",
			Long:        "dynamic-forward",
			Kind:        flagStringSlice,
			Scope:       scopeSSHOnly,
			ValueHint:   "SPEC",
			Unsupported: true,
			Description: "Dynamic SOCKS5 port forwarding.",
			Set:         func(o *Options, v string, _ bool) error { o.DynamicForwards = append(o.DynamicForwards, v); return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "R",
			Long:        "remote-forward",
			Kind:        flagStringSlice,
			Scope:       scopeSSHOnly,
			ValueHint:   "SPEC",
			Unsupported: true,
			Description: "Remote-to-local port forwarding.",
			Set:         func(o *Options, v string, _ bool) error { o.RemoteForwards = append(o.RemoteForwards, v); return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "o",
			Long:        "option",
			Kind:        flagStringSlice,
			Scope:       scopeSSHOnly,
			ValueHint:   "OPTION",
			Unsupported: true,
			Description: "OpenSSH configuration option (key=value).",
			Set:         func(o *Options, v string, _ bool) error { o.SSHOptions = append(o.SSHOptions, v); return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "X",
			Long:        "x11-untrusted",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Unsupported: true,
			Description: "Untrusted X11 forwarding.",
			Set:         func(o *Options, _ string, b bool) error { o.X11Untrusted = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "Y",
			Long:        "x11-trusted",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Unsupported: true,
			Description: "Trusted X11 forwarding.",
			Set:         func(o *Options, _ string, b bool) error { o.X11Trusted = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "x11-untrusted-timeout",
			Kind:        flagString,
			Scope:       scopeSSHOnly,
			ValueHint:   "DURATION",
			Default:     "10m",
			Unsupported: true,
			Description: "Timeout for untrusted X11 forwarding.",
			Set:         func(o *Options, v string, _ bool) error { o.X11Timeout = v; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "local",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Unsupported: true,
			Description: "Execute command locally after connecting.",
			Set:         func(o *Options, _ string, b bool) error { o.LocalExec = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Short:       "f",
			Long:        "fork-after-authentication",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Unsupported: true,
			Description: "Run in background after authentication.",
			Set:         func(o *Options, _ string, b bool) error { o.ForkAfterAuth = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "invite",
			Kind:        flagStringSlice,
			Scope:       scopeSSHOnly,
			ValueHint:   "USERS",
			Unsupported: true,
			Description: "Invite people to a moderated session.",
			Set:         func(o *Options, v string, _ bool) error { o.Invite = append(o.Invite, v); return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "reason",
			Kind:        flagString,
			Scope:       scopeSSHOnly,
			ValueHint:   "REASON",
			Unsupported: true,
			Description: "Purpose of a moderated session.",
			Set:         func(o *Options, v string, _ bool) error { o.SessionReason = v; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "participant-req",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Unsupported: true,
			Description: "Show required participants for a moderated session.",
			Set:         func(o *Options, _ string, b bool) error { o.ParticipantReq = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "log-dir",
			Kind:        flagString,
			Scope:       scopeSSHOnly,
			ValueHint:   "DIR",
			Unsupported: true,
			Description: "Directory to log multi-node command output.",
			Set:         func(o *Options, v string, _ bool) error { o.LogDir = v; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "request-mode",
			Kind:        flagString,
			Scope:       scopeSSHOnly,
			ValueHint:   "MODE",
			Default:     "resource",
			EnvVar:      "TELEPORT_REQUEST_MODE",
			Description: "Automatic access request mode (accepted for tsh compatibility).",
			Set:         func(o *Options, v string, _ bool) error { o.RequestMode = v; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "disable-access-request",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Description: "Disable automatic resource access requests.",
			Set:         func(o *Options, _ string, b bool) error { o.DisableAccessReq = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "no-resume",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			EnvVar:      "TELEPORT_NO_RESUME",
			Description: "Disable SSH connection resumption.",
			Set:         func(o *Options, _ string, b bool) error { o.NoResume = b; return nil },
		},
		{
			Group:       "SSH Session & Forwarding",
			Long:        "relogin",
			Kind:        flagBool,
			Scope:       scopeSSHOnly,
			Negatable:   true,
			Description: "Permit re-authentication on a failed command.",
			Set:         func(o *Options, _ string, b bool) error { o.Relogin = b; return nil },
		},

		// --- Listing & Filtering ---
		{
			Group:       "Listing & Filtering",
			Short:       "f",
			Long:        "format",
			Kind:        flagString,
			Scope:       scopeLSOnly,
			ValueHint:   "FORMAT",
			Default:     "text",
			Description: "Output format: text, json, yaml, or names.",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "text", "json", "yaml", "names":
					o.LSFormat = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --format %q for ls (expected one of: text, json, yaml, names)", v)
				}
			},
		},
		{
			Group:       "Listing & Filtering",
			Long:        "search",
			Kind:        flagString,
			Scope:       scopeLSOnly,
			ValueHint:   "KEYWORDS",
			Description: "Comma-separated search keywords or quoted phrases (e.g. foo,\"web prod\").",
			Set:         func(o *Options, v string, _ bool) error { o.LSSearch = v; return nil },
		},
		{
			Group:       "Listing & Filtering",
			Long:        "query",
			Kind:        flagString,
			Scope:       scopeLSOnly,
			ValueHint:   "EXPR",
			Description: "Predicate filter expression (e.g. 'labels[\"env\"] == \"prod\"').",
			Set:         func(o *Options, v string, _ bool) error { o.LSQuery = v; return nil },
		},
		{
			Group:       "Listing & Filtering",
			Short:       "R",
			Long:        "all",
			Kind:        flagBool,
			Scope:       scopeLSOnly,
			Negatable:   true,
			Description: "List nodes across all stored valid proxy profiles.",
			Set:         func(o *Options, _ string, b bool) error { o.LSAll = b; return nil },
		},

		// --- Status Options ---
		{
			Group:       "Status Options",
			Short:       "f",
			Long:        "format",
			Kind:        flagString,
			Scope:       scopeStatusOnly,
			ValueHint:   "FORMAT",
			Default:     "text",
			Description: "Output format: text, json, or yaml.",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "text", "json", "yaml":
					o.StatusFormat = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --format %q for status (expected one of: text, json, yaml)", v)
				}
			},
		},
		{
			Group:       "Status Options",
			Long:        "client",
			Kind:        flagBool,
			Scope:       scopeStatusOnly,
			Negatable:   true,
			Description: "Show client information only (no server connection required).",
			Set:         func(o *Options, _ string, b bool) error { o.StatusClientOnly = b; return nil },
		},

		// --- Output & Keys ---
		{
			Group:       "Output & Keys",
			Short:       "o",
			Long:        "out",
			Kind:        flagString,
			Scope:       scopeLoginOnly,
			ValueHint:   "OUT",
			Description: "Write credentials to an identity file instead of updating ~/.tsh.",
			Set:         func(o *Options, v string, _ bool) error { o.Out = v; return nil },
		},
		{
			Group:       "Output & Keys",
			Short:       "f",
			Long:        "format",
			Kind:        flagString,
			Scope:       scopeLoginOnly,
			ValueHint:   "FORMAT",
			Default:     "file",
			Description: "Identity output format: file, openssh, or kubernetes.",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "file", "openssh", "kubernetes":
					o.Format = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --format %q (expected one of: file, openssh, kubernetes)", v)
				}
			},
		},
		{
			Group:       "Output & Keys",
			Long:        "overwrite",
			Kind:        flagBool,
			Scope:       scopeLoginOnly,
			Negatable:   true,
			Description: "Overwrite an existing identity output file specified with -o/--out.",
			Set:         func(o *Options, _ string, b bool) error { o.Overwrite = b; return nil },
		},
		{
			Group:       "Output & Keys",
			Short:       "i",
			Long:        "identity",
			Kind:        flagString,
			ValueHint:   "IDENTITY",
			EnvVar:      "TELEPORT_IDENTITY_FILE",
			Description: "Path to an existing Teleport identity file.",
			Set:         func(o *Options, v string, _ bool) error { o.Identity = v; return nil },
		},
		{
			Group:       "Output & Keys",
			Short:       "k",
			Long:        "add-keys-to-agent",
			Kind:        flagString,
			ValueHint:   "MODE",
			Default:     "auto",
			EnvVar:      "TELEPORT_ADD_KEYS_TO_AGENT",
			Description: "Controls ssh-agent key loading: auto, no, yes, or only.",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "auto", "no", "yes", "only":
					o.AddKeysToAgent = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --add-keys-to-agent %q (expected one of: auto, no, yes, only)", v)
				}
			},
		},
		{
			Group:       "Output & Keys",
			Long:        "cert-format",
			Kind:        flagString,
			ValueHint:   "CERT-FORMAT",
			Description: "SSH certificate format: standard or oldssh.",
			Set: func(o *Options, v string, _ bool) error {
				switch v {
				case "", "standard", "oldssh":
					o.CertFormat = v
					return nil
				default:
					return fmt.Errorf("invalid --cert-format %q (expected standard or oldssh)", v)
				}
			},
		},

		// --- Access Requests ---
		{
			Group:       "Access Requests",
			Long:        "request-roles",
			Kind:        flagStringSlice,
			Scope:       scopeLoginOnly,
			ValueHint:   "ROLES",
			Description: "Request one or more extra roles (comma-separated or repeatable).",
			Set: func(o *Options, v string, _ bool) error {
				for _, part := range strings.Split(v, ",") {
					if p := strings.TrimSpace(part); p != "" {
						o.RequestRoles = append(o.RequestRoles, p)
					}
				}
				return nil
			},
		},
		{
			Group:       "Access Requests",
			Long:        "request-reason",
			Kind:        flagString,
			Scope:       scopeGlobal,
			ValueHint:   "REASON",
			Description: "Reason for requesting additional roles or access.",
			Set:         func(o *Options, v string, _ bool) error { o.RequestReason = v; return nil },
		},
		{
			Group:       "Access Requests",
			Long:        "request-reviewers",
			Kind:        flagStringSlice,
			Scope:       scopeLoginOnly,
			ValueHint:   "REVIEWERS",
			Description: "Suggested reviewers for the role access request.",
			Set: func(o *Options, v string, _ bool) error {
				for _, part := range strings.Split(v, ",") {
					if p := strings.TrimSpace(part); p != "" {
						o.RequestReviewers = append(o.RequestReviewers, p)
					}
				}
				return nil
			},
		},
		{
			Group:       "Access Requests",
			Long:        "request-nowait",
			Kind:        flagBool,
			Scope:       scopeLoginOnly,
			Negatable:   true,
			Description: "Finish without waiting for access request approval.",
			Set:         func(o *Options, _ string, b bool) error { o.RequestNoWait = b; return nil },
		},
		{
			Group:       "Access Requests",
			Long:        "request-id",
			Kind:        flagString,
			Scope:       scopeLoginOnly,
			ValueHint:   "REQUEST-ID",
			Description: "Reissue login certificates with an already-approved access request ID.",
			Set:         func(o *Options, v string, _ bool) error { o.RequestID = v; return nil },
		},

		// --- Browser & SSO ---
		{
			Group:       "Browser & SSO",
			Long:        "bind-addr",
			Kind:        flagString,
			ValueHint:   "HOST:PORT",
			EnvVar:      "TELEPORT_LOGIN_BIND_ADDR",
			Description: "Override loopback host:port used for the local SSO/MFA callback listener.",
			Set:         func(o *Options, v string, _ bool) error { o.BindAddr = v; return nil },
		},
		{
			Group:       "Browser & SSO",
			Long:        "callback",
			Kind:        flagString,
			ValueHint:   "HOST:PORT",
			Description: "Override base host:port in the callback URL. Requires --bind-addr.",
			Set:         func(o *Options, v string, _ bool) error { o.Callback = v; return nil },
		},
		{
			Group:       "Browser & SSO",
			Long:        "browser",
			Kind:        flagString,
			Scope:       scopeGlobal,
			ValueHint:   "BROWSER",
			Description: "Set to 'none' to suppress opening a browser, or pass a browser command.",
			Set:         func(o *Options, v string, _ bool) error { o.Browser = v; return nil },
		},
		{
			Group:       "Browser & SSO",
			Long:        "mfa-mode",
			Kind:        flagString,
			ValueHint:   "MODE",
			Default:     "auto",
			EnvVar:      "TELEPORT_MFA_MODE",
			Description: "Preferred MFA mode: auto, cross-platform, platform, browser, or otp (sso unsupported).",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "auto", "cross-platform", "platform", "otp", "sso", "browser":
					o.MFAMode = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --mfa-mode %q (expected one of: auto, cross-platform, platform, otp, sso, browser)", v)
				}
			},
		},

		// --- Diagnostics & Advanced ---
		{
			Group:       "Diagnostics & Advanced",
			Short:       "v",
			Long:        "verbose",
			Kind:        flagBool,
			Scope:       scopeLoginStatusLS,
			Negatable:   true,
			Description: "Show extended details (certificate OIDs/paths, or node UUIDs & logins).",
			Set:         func(o *Options, _ string, b bool) error { o.Verbose = b; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Short:       "d",
			Long:        "debug",
			Kind:        flagBool,
			Negatable:   true,
			Description: "Emit verbose protocol trace logs (secrets always redacted).",
			Set:         func(o *Options, _ string, b bool) error { o.Debug = b; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "skip-version-check",
			Kind:        flagBool,
			Negatable:   true,
			Description: "Skip server/client minimum version compatibility checks.",
			Set:         func(o *Options, _ string, b bool) error { o.SkipVersionCheck = b; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "mlock",
			Kind:        flagString,
			ValueHint:   "MODE",
			Default:     "auto",
			EnvVar:      "TELEPORT_MLOCK_MODE",
			Description: "Process memory locking mode: off, auto, best_effort, or strict.",
			Set: func(o *Options, v string, _ bool) error {
				switch strings.ToLower(v) {
				case "off", "auto", "best_effort", "strict":
					o.MLock = strings.ToLower(v)
					return nil
				default:
					return fmt.Errorf("invalid --mlock %q (expected one of: off, auto, best_effort, strict)", v)
				}
			},
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "enable-escape-sequences",
			Kind:        flagBool,
			Negatable:   true,
			Default:     "true",
			Description: "Enable SSH escape sequences (~., ~?, ~~) during interactive PTY sessions.",
			Set:         func(o *Options, _ string, b bool) error { o.EnableEscapeSequences = b; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Short:       "J",
			Long:        "jumphost",
			Kind:        flagString,
			ValueHint:   "JUMPHOST",
			Description: "SSH jumphost (accepted for tsh CLI flag compatibility).",
			Set:         func(o *Options, v string, _ bool) error { o.JumpHost = v; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "headless",
			Kind:        flagBool,
			Negatable:   true,
			EnvVar:      "TELEPORT_HEADLESS",
			Description: "Use headless login (stateless in-memory keys; shorthand for --auth=headless).",
			Set:         func(o *Options, _ string, b bool) error { o.Headless = b; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "relay",
			Kind:        flagString,
			ValueHint:   "RELAY",
			EnvVar:      "TELEPORT_RELAY",
			Unsupported: true,
			Description: "Teleport relay address (none/default accepted; custom relays unsupported).",
			Set:         func(o *Options, v string, _ bool) error { o.Relay = v; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "piv-slot",
			Kind:        flagString,
			ValueHint:   "PIV-SLOT",
			EnvVar:      "TELEPORT_PIV_SLOT",
			Unsupported: true,
			Description: "Hardware key PIV slot (e.g. 9d).",
			Set:         func(o *Options, v string, _ bool) error { o.PIVSlot = v; return nil },
		},
		{
			Group:       "Diagnostics & Advanced",
			Long:        "scope",
			Kind:        flagString,
			Scope:       scopeLoginOnly,
			ValueHint:   "SCOPE",
			Unsupported: true,
			Description: "Pin credentials to a Teleport scope.",
			Set:         func(o *Options, v string, _ bool) error { o.Scope = v; o.ScopeSet = true; return nil },
		},
	}
}

// ParseArgs parses neo-tsh CLI arguments, supporting global flags before or after the subcommand,
// --[no-] boolean negation, and preserving remote SSH command tokens verbatim after <[user@]host>.
func ParseArgs(args []string) (*Options, error) {
	opts := defaultOptions()
	specs := allFlagSpecs()

	// Note: -o and -f exist in both login (-o/--out, -f/--format) and ssh (-o/--option, -f/--fork-after-authentication).
	// Resolve short flags contextually based on the active command!
	lookupLong := func(name string, cmd string) *flagSpec {
		for i := range specs {
			if specs[i].Long == name && flagAllowedForCommand(specs[i].Scope, cmd) {
				return &specs[i]
			}
		}
		// Fallback to any matching long name so we can give a clear "only valid with X" error.
		for i := range specs {
			if specs[i].Long == name {
				return &specs[i]
			}
		}
		return nil
	}

	lookupShort := func(short string, cmd string) *flagSpec {
		for i := range specs {
			if specs[i].Short == short && flagAllowedForCommand(specs[i].Scope, cmd) {
				return &specs[i]
			}
		}
		for i := range specs {
			if specs[i].Short == short {
				return &specs[i]
			}
		}
		return nil
	}

	var positionals []string
	var usedScoped []struct {
		flag  string
		scope flagScope
	}
	stopFlags := false

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if stopFlags {
			positionals = append(positionals, arg)
			continue
		}

		if arg == "--" {
			stopFlags = true
			continue
		}

		if arg == "-h" || arg == "--help" {
			opts.ShowHelp = true
			continue
		}

		if arg == "--version" && opts.Command == "" {
			opts.Command = "version"
			continue
		}

		// Long flag: --foo, --foo=bar, --no-foo
		if strings.HasPrefix(arg, "--") {
			raw := arg[2:]
			name := raw
			hasEq := false
			eqVal := ""
			if eq := strings.IndexByte(raw, '='); eq >= 0 {
				name = raw[:eq]
				eqVal = raw[eq+1:]
				hasEq = true
			}

			negated := false
			spec := lookupLong(name, opts.Command)
			if spec == nil && strings.HasPrefix(name, "no-") {
				if cand := lookupLong(strings.TrimPrefix(name, "no-"), opts.Command); cand != nil && cand.Negatable {
					spec = cand
					negated = true
				}
			}
			if spec == nil {
				return nil, fmt.Errorf("unknown flag --%s (run with --help to see available flags)", name)
			}

			if spec.Scope != scopeGlobal {
				usedScoped = append(usedScoped, struct {
					flag  string
					scope flagScope
				}{"--" + spec.Long, spec.Scope})
			}

			if spec.Kind == flagBool {
				val := !negated
				if hasEq {
					parsed, err := strconv.ParseBool(eqVal)
					if err != nil {
						return nil, fmt.Errorf("invalid boolean value %q for --%s", eqVal, name)
					}
					if negated {
						val = !parsed
					} else {
						val = parsed
					}
				}
				if err := spec.Set(opts, "", val); err != nil {
					return nil, err
				}
				continue
			}

			var val string
			if hasEq {
				val = eqVal
			} else {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag --%s requires a value", spec.Long)
				}
				i++
				val = args[i]
			}
			if err := spec.Set(opts, val, false); err != nil {
				return nil, err
			}
			continue
		}

		// Short flag: -l, -l=val, -l val, -t, -Nt, -L8080:127.0.0.1:80
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			raw := arg[1:]
			name := raw
			hasEq := false
			eqVal := ""
			if eq := strings.IndexByte(raw, '='); eq >= 0 {
				name = raw[:eq]
				eqVal = raw[eq+1:]
				hasEq = true
			} else if len(raw) > 1 {
				first := raw[:1]
				if s := lookupShort(first, opts.Command); s != nil && s.Kind != flagBool {
					name = first
					eqVal = raw[1:]
					hasEq = true
				}
			}

			spec := lookupShort(name, opts.Command)
			if spec == nil {
				if !hasEq && len(raw) > 1 {
					allBool := true
					for _, ch := range raw {
						s := lookupShort(string(ch), opts.Command)
						if s == nil || s.Kind != flagBool {
							allBool = false
							break
						}
					}
					if allBool {
						for _, ch := range raw {
							s := lookupShort(string(ch), opts.Command)
							if s.Scope != scopeGlobal {
								usedScoped = append(usedScoped, struct {
									flag  string
									scope flagScope
								}{"-" + s.Short, s.Scope})
							}
							if err := s.Set(opts, "", true); err != nil {
								return nil, err
							}
						}
						continue
					}
				}
				return nil, fmt.Errorf("unknown flag -%s (run with --help to see available flags)", name)
			}

			if spec.Scope != scopeGlobal {
				usedScoped = append(usedScoped, struct {
					flag  string
					scope flagScope
				}{"-" + spec.Short, spec.Scope})
			}

			if spec.Kind == flagBool {
				val := true
				if hasEq {
					parsed, err := strconv.ParseBool(eqVal)
					if err != nil {
						return nil, fmt.Errorf("invalid boolean value %q for -%s", eqVal, name)
					}
					val = parsed
				}
				if err := spec.Set(opts, "", val); err != nil {
					return nil, err
				}
				continue
			}

			var val string
			if hasEq {
				val = eqVal
			} else {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag -%s requires a value", spec.Short)
				}
				i++
				val = args[i]
			}
			if err := spec.Set(opts, val, false); err != nil {
				return nil, err
			}
			continue
		}

		// Positional token: first non-flag selects subcommand if not yet set.
		if opts.Command == "" {
			switch arg {
			case "login", "logout", "ssh", "status", "ls", "headless", "version", "help":
				opts.Command = arg
				continue
			default:
				return nil, fmt.Errorf("unknown command %q (expected 'login', 'logout', 'ssh', 'status', 'ls', or 'headless'; run with --help)", arg)
			}
		}

		positionals = append(positionals, arg)
		// For 'ssh', once <[user@]host> is captured, stop parsing flags so remote commands like `ls -la` pass through verbatim!
		if opts.Command == "ssh" && len(positionals) == 1 {
			stopFlags = true
		}
	}

	if opts.Command == "help" {
		opts.ShowHelp = true
		opts.Command = ""
		if len(positionals) > 0 {
			switch positionals[0] {
			case "login", "logout", "ssh", "status", "ls", "headless":
				opts.Command = positionals[0]
			}
		}
		return opts, nil
	}

	if opts.ShowHelp {
		return opts, nil
	}

	if opts.Command == "" {
		opts.ShowHelp = true
		return opts, nil
	}

	// Enforce command-specific flag scopes cleanly.
	for _, u := range usedScoped {
		if !flagAllowedForCommand(u.scope, opts.Command) {
			return nil, fmt.Errorf("flag %s is not valid with %q", u.flag, opts.Command)
		}
	}

	switch opts.Command {
	case "login":
		if len(positionals) > 1 {
			return nil, fmt.Errorf("unexpected extra arguments: %s (expected at most one [<cluster>])", strings.Join(positionals[1:], " "))
		}
		if len(positionals) == 1 {
			opts.Cluster = positionals[0]
		}
	case "logout":
		if len(positionals) > 0 {
			return nil, fmt.Errorf("'logout' does not take positional arguments (got %q)", positionals[0])
		}
	case "status":
		if len(positionals) > 0 {
			return nil, fmt.Errorf("'status' does not take positional arguments (got %q)", positionals[0])
		}
	case "ls":
		if len(positionals) > 1 {
			return nil, fmt.Errorf("unexpected extra arguments for 'ls': %s (expected optional comma-separated <labels>)", strings.Join(positionals[1:], " "))
		}
		if len(positionals) == 1 {
			opts.LSLabels = positionals[0]
		}
	case "ssh":
		if len(positionals) == 0 {
			return nil, fmt.Errorf("'ssh' requires a target <[user@]host> (run 'neo-tsh ssh --help')")
		}
		opts.SSHTarget = positionals[0]
		if len(positionals) > 1 {
			opts.SSHCommand = positionals[1:]
		}
	case "headless":
		if len(positionals) == 0 {
			opts.ShowHelp = true
			return opts, nil
		}
		if len(positionals) != 2 || (positionals[0] != "approve" && positionals[0] != "deny") {
			return nil, fmt.Errorf("usage: neo-tsh headless <approve|deny> [<flags>] <request-id>")
		}
		opts.HeadlessAction = positionals[0]
		opts.HeadlessRequestID = positionals[1]
	}

	return opts, nil
}

func flagAllowedForCommand(scope flagScope, cmd string) bool {
	switch scope {
	case scopeGlobal:
		return true
	case scopeLoginOnly:
		return cmd == "" || cmd == "login"
	case scopeSSHOnly:
		return cmd == "" || cmd == "ssh"
	case scopeStatusOnly:
		return cmd == "" || cmd == "status"
	case scopeLSOnly:
		return cmd == "" || cmd == "ls"
	case scopeLoginStatusLS:
		return cmd == "" || cmd == "login" || cmd == "status" || cmd == "ls"
	case scopeSSHOrLS:
		return cmd == "" || cmd == "ssh" || cmd == "ls"
	default:
		return false
	}
}

// ValidateUnsupportedV1Flags enforces fail-closed behavior for flags outside v1.2 scope.
func ValidateUnsupportedV1Flags(opts *Options) error {
	if opts.PIVSlot != "" {
		return &UnsupportedError{
			Feature: "Hardware key / PIV (--piv-slot)",
			Reason:  "PIV/PKCS#11/HSM hardware keys are excluded from the v1.2 protocol specification.",
		}
	}
	switch opts.MFAMode {
	case "", "auto", "otp", "cross-platform", "platform", "browser":
	default:
		return &UnsupportedError{
			Feature: fmt.Sprintf("MFA mode %q (--mfa-mode=%s)", opts.MFAMode, opts.MFAMode),
			Reason:  "v1.2 supports auto, cross-platform (FIDO2), platform/browser (Browser MFA), and otp (TOTP); SSO MFA is not yet specified.",
		}
	}
	if opts.Relay != "" && !strings.EqualFold(opts.Relay, "none") && !strings.EqualFold(opts.Relay, "default") {
		return &UnsupportedError{
			Feature: fmt.Sprintf("Teleport relay (%q)", opts.Relay),
			Reason:  "Custom Teleport relays are excluded from the v1.2 protocol specification.",
		}
	}
	if opts.ScopeSet && opts.Scope != "" {
		return &UnsupportedError{
			Feature: fmt.Sprintf("Scoped credentials (--scope=%s)", opts.Scope),
			Reason:  "Teleport Scopes are excluded from the v1.2 protocol specification.",
		}
	}
	if opts.Callback != "" && opts.BindAddr == "" {
		return fmt.Errorf("--callback must be used together with --bind-addr")
	}

	// SSH cutlist flags
	if len(opts.DynamicForwards) > 0 {
		return &UnsupportedError{Feature: "Dynamic SOCKS5 forwarding (-D)", Reason: "SOCKS5 dynamic forwarding is excluded from v1."}
	}
	if len(opts.RemoteForwards) > 0 {
		return &UnsupportedError{Feature: "Remote port forwarding (-R)", Reason: "Remote port forwarding (-R) is excluded from v1; use -L for local port forwarding."}
	}
	if opts.X11Untrusted || opts.X11Trusted || opts.X11Timeout != "" {
		return &UnsupportedError{Feature: "X11 forwarding (-X / -Y)", Reason: "X11 forwarding is excluded from v1."}
	}
	if opts.ForkAfterAuth {
		return &UnsupportedError{Feature: "Background fork (-f)", Reason: "Forking to background after authentication is excluded from v1."}
	}
	if opts.LocalExec {
		return &UnsupportedError{Feature: "Local command execution (--local)", Reason: "--local execution is excluded from v1."}
	}
	if len(opts.Invite) > 0 || opts.SessionReason != "" || opts.ParticipantReq {
		return &UnsupportedError{Feature: "Moderated sessions (--invite / --reason / --participant-req)", Reason: "Moderated session controls are excluded from v1."}
	}
	if opts.LogDir != "" {
		return &UnsupportedError{Feature: "Multi-node log directory (--log-dir)", Reason: "Multi-node execution logging (--log-dir) is excluded from v1."}
	}
	if len(opts.SSHOptions) > 0 {
		return &UnsupportedError{Feature: "OpenSSH options (-o/--option)", Reason: "Arbitrary OpenSSH -o options are excluded from v1."}
	}

	return nil
}

// UnsupportedError signals a parsed compatibility flag that is intentionally unsupported in v1.2.
type UnsupportedError struct {
	Feature string
	Reason  string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("%s is not supported: %s", e.Feature, e.Reason)
}

// BuildHelpDoc generates structured HelpDoc for root, login, logout, ssh, status, ls, or headless.
func BuildHelpDoc(command string) ui.HelpDoc {
	switch command {
	case "login":
		return buildLoginHelp()
	case "logout":
		return buildLogoutHelp()
	case "ssh":
		return buildSSHHelp()
	case "status":
		return buildStatusHelp()
	case "ls":
		return buildLSHelp()
	case "headless":
		return buildHeadlessHelp()
	default:
		return buildRootHelp()
	}
}

func buildRootHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh",
		Version: "v" + Version,
		Summary: "A fast, minimal Teleport CLI with native SSH, WebAuthn/CTAP2, Browser MFA, and ~/.tsh compatibility.",
		Usage: []string{
			"neo-tsh login [<flags>] [<cluster>]",
			"neo-tsh status [<flags>]",
			"neo-tsh ls [<flags>] [<labels>]",
			"neo-tsh ssh [<flags>] <[user@]host> [<command>...]",
			"neo-tsh logout [<flags>]",
			"neo-tsh headless <approve|deny> [<flags>] <request-id>",
		},
		Commands: []ui.HelpItem{
			{Name: "login", Description: "Log in to a Teleport cluster and retrieve short-lived SSH & TLS certificates."},
			{Name: "status", Description: "Display active proxy profiles, roles, logins, and retrieved certificates."},
			{Name: "ls", Description: "List and search remote SSH nodes in the cluster."},
			{Name: "ssh", Description: "Run an interactive shell, execute commands, or forward ports over Teleport ProxySSH."},
			{Name: "logout", Description: "Delete stored cluster certificates, keys, and active profiles."},
			{Name: "headless", Description: "Approve or deny pending headless CLI login requests via WebAuthn MFA."},
			{Name: "version", Description: "Print neo-tsh version information."},
			{Name: "help", Description: "Show help for a command (e.g. 'neo-tsh help ssh')."},
		},
		Notes: []string{
			"Global flags (--proxy, --user, --insecure, etc.) may be placed before or after the subcommand.",
			"Credentials are stored in ~/.tsh (or $TELEPORT_HOME) in full tsh-compatible format with 0600 key permissions.",
			"TLS routing (proxy_listener_mode: multiplex) is required; legacy separate-port clusters fail closed.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Log in to a cluster (auto TOTP / FIDO2 CTAP2 / Browser MFA / SSO)", Command: "neo-tsh login --proxy=teleport.example.com --user=alice"},
			{Comment: "Open an interactive SSH shell on a node", Command: "neo-tsh ssh root@prod-web-01"},
			{Comment: "Run a remote command with clean stdout piping", Command: "neo-tsh ssh alice@prod-web-01 uname -a"},
			{Comment: "Forward local loopback port 8080 to a remote service", Command: "neo-tsh ssh -N -L 8080:127.0.0.1:80 alice@prod-web-01"},
			{Comment: "Log out and wipe all stored session credentials", Command: "neo-tsh logout"},
		},
		Footer: "Run 'neo-tsh <command> --help' for the full flag reference of any command.",
	}
}

func buildLoginHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh login",
		Version: "v" + Version,
		Summary: "Log in to a Teleport cluster and retrieve short-lived session certificates.",
		Usage: []string{
			"neo-tsh login [<flags>] [<cluster>]",
			"neo-tsh [<flags>] login [<cluster>]",
		},
		Args: []ui.HelpItem{
			{Name: "[<cluster>]", Description: "Specify the Teleport cluster (root or leaf) to connect to."},
		},
		FlagGroups: groupFlagsFor("login"),
		Notes: []string{
			"The proxy address format is host[:https_port[,ssh_proxy_port]] (defaults to port 443).",
			"Local authentication supports TOTP, direct FIDO2/WebAuthn security keys (pure-Go CTAP2), Browser MFA (--mfa-mode=browser), passwordless (--auth=passwordless), and headless (--headless).",
			"SSO authentication (OIDC, SAML, GitHub) uses a one-time loopback callback encrypted with AES-256-GCM.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Use custom HTTPS port 8080 and SSH proxy port 8023", Command: "neo-tsh --proxy=host.example.com:8080,8023 login"},
			{Comment: "Log in with WebAuthn via Browser MFA (Touch ID, passkeys, or security keys)", Command: "neo-tsh login --proxy=host.example.com --mfa-mode=browser"},
			{Comment: "Log in passwordless with a FIDO2 discoverable security key", Command: "neo-tsh login --proxy=host.example.com --auth=passwordless"},
			{Comment: "Initiate stateless headless login (in-memory 1m certs)", Command: "neo-tsh login --headless --proxy=host.example.com --user=alice"},
			{Comment: "Export an OpenSSH keypair and certificate to a custom path", Command: "neo-tsh login --proxy=host.example.com -o ./id_teleport -f openssh"},
		},
		Footer: "Environment variables like $TELEPORT_PROXY, $TELEPORT_USER, and $TELEPORT_HOME are honored automatically.",
	}
}

func buildSSHHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh ssh",
		Version: "v" + Version,
		Summary: "Run an interactive shell, execute a remote command, or forward local ports via Teleport ProxySSH.",
		Usage: []string{
			"neo-tsh ssh [<flags>] <[user@]host> [<command>...]",
			"neo-tsh [<flags>] ssh <[user@]host> [<command>...]",
		},
		Args: []ui.HelpItem{
			{Name: "<[user@]host>", Description: "Remote node hostname/UUID and optional OS login (required)."},
			{Name: "[<command>...]", Description: "Command and arguments to execute remotely (passed verbatim)."},
		},
		FlagGroups: groupFlagsFor("ssh"),
		Notes: []string{
			"Connects natively over Teleport Proxy's TransportService.ProxySSH ALPN gRPC stream with Host CA certificate verification.",
			"Interactive sessions support live terminal resize (SIGWINCH), 30s keepalives, and escape sequences (~., ~?, ~~).",
			"Local port forwarding (-L) binds loopback only (127.0.0.1 / ::1) by default.",
			"Per-session SSH MFA (TOTP, FIDO2 CTAP2, Browser MFA) and stateless --headless SSH are supported automatically.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Start an interactive shell on node prod-01 as root", Command: "neo-tsh ssh root@prod-01"},
			{Comment: "Execute a command (flags after host go straight to remote command)", Command: "neo-tsh ssh alice@prod-01 ls -la /var/log"},
			{Comment: "Force PTY allocation for an interactive command", Command: "neo-tsh ssh -t alice@prod-01 top"},
			{Comment: "Forward local port 5432 to a remote host without opening a shell", Command: "neo-tsh ssh -N -L 127.0.0.1:5432:127.0.0.1:5432 alice@db-bastion"},
			{Comment: "Stateless headless SSH without storing any keys on disk", Command: "neo-tsh ssh --headless --proxy=teleport.example.com --user=alice root@prod-01"},
		},
	}
}

func buildLSHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh ls",
		Version: "v" + Version,
		Summary: "List and search remote SSH nodes across your Teleport cluster.",
		Usage: []string{
			"neo-tsh ls [<flags>] [<labels>]",
			"neo-tsh [<flags>] ls [<labels>]",
		},
		Args: []ui.HelpItem{
			{Name: "[<labels>]", Description: "Comma-separated label filters (e.g. env=prod,role=web)."},
		},
		FlagGroups: groupFlagsFor("ls"),
		Notes: []string{
			"Queries proto.AuthService/ListUnifiedResources over Cluster-CA mTLS with automatic pagination.",
			"Only nodes permitted by your Teleport roles are returned.",
			"Use -v to include node UUIDs and allowed SSH logins, or -f names/json/yaml for scripting.",
		},
		Examples: []ui.HelpExample{
			{Comment: "List all accessible SSH nodes in a clean table", Command: "neo-tsh ls"},
			{Comment: "Filter nodes by labels", Command: "neo-tsh ls env=prod,region=us-east-1"},
			{Comment: "Fuzzy search by keyword or predicate query", Command: "neo-tsh ls --search=web,api --query='labels[\"env\"] == \"prod\"'"},
			{Comment: "Show node UUIDs and allowed SSH logins", Command: "neo-tsh ls -v"},
			{Comment: "Output bare hostnames (great for scripts)", Command: "neo-tsh ls -f names"},
		},
	}
}

func buildStatusHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh status",
		Version: "v" + Version,
		Summary: "Display the list of stored proxy profiles and retrieved session certificates.",
		Usage: []string{
			"neo-tsh status [<flags>]",
			"neo-tsh [<flags>] status",
		},
		FlagGroups: groupFlagsFor("status"),
		Notes: []string{
			"Reads local profiles and certificates from ~/.tsh (or $TELEPORT_HOME) without contacting the cluster.",
			"Exits 0 when the active session is valid, and exits 1 when logged out, expired, or invalid.",
			"Use -f json or -f yaml for machine-readable output.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Show current session status card", Command: "neo-tsh status"},
			{Comment: "Show extended certificate, OID, and file path details", Command: "neo-tsh status -v"},
			{Comment: "Output active and stored profiles as JSON", Command: "neo-tsh status -f json"},
		},
	}
}

func buildLogoutHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh logout",
		Version: "v" + Version,
		Summary: "Delete stored Teleport cluster certificates, private keys, and active profiles.",
		Usage: []string{
			"neo-tsh logout [<flags>]",
			"neo-tsh [<flags>] logout",
		},
		FlagGroups: groupFlagsFor("logout"),
		Notes: []string{
			"Without --proxy, logout removes all stored profiles and credentials under ~/.tsh (or $TELEPORT_HOME).",
			"With --proxy, logout removes only credentials for that specific proxy and preserves other profiles.",
			"Any matching Teleport SSH keys loaded in ssh-agent ($SSH_AUTH_SOCK) are also removed.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Log out of all clusters and delete all cached keys", Command: "neo-tsh logout"},
			{Comment: "Log out of a single proxy only", Command: "neo-tsh logout --proxy=localhost:3080"},
		},
	}
}

func buildHeadlessHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-tsh headless",
		Version: "v" + Version,
		Summary: "Approve or deny pending headless CLI authentication requests from an authenticated workstation.",
		Usage: []string{
			"neo-tsh headless approve [<flags>] <request-id>",
			"neo-tsh headless deny [<flags>] <request-id>",
		},
		Args: []ui.HelpItem{
			{Name: "<request-id>", Description: "UUID displayed on the remote headless machine."},
		},
		Notes: []string{
			"Requires an active authenticated local-user session (run 'neo-tsh login' first).",
			"Approving always displays the request ID and remote client IP, asks for confirmation, and requires a fresh WebAuthn security key touch.",
			"Denying requires no MFA and immediately fails the remote headless login request.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Approve a pending headless login request with your security key", Command: "neo-tsh headless approve --proxy=teleport.example.com 9d7b4e63-1500-57a1-a55e-dad53840796e"},
			{Comment: "Deny an unexpected headless login request", Command: "neo-tsh headless deny 9d7b4e63-1500-57a1-a55e-dad53840796e"},
		},
	}
}

func groupFlagsFor(cmd string) []ui.HelpFlagGroup {
	specs := allFlagSpecs()
	order := []string{}
	byGroup := map[string][]ui.HelpFlag{}

	for _, s := range specs {
		if !flagAllowedForCommand(s.Scope, cmd) {
			continue
		}
		if _, exists := byGroup[s.Group]; !exists {
			order = append(order, s.Group)
		}
		byGroup[s.Group] = append(byGroup[s.Group], ui.HelpFlag{
			Short:       s.Short,
			Long:        s.Long,
			Negatable:   s.Negatable,
			ValueHint:   s.ValueHint,
			Default:     s.Default,
			EnvVar:      s.EnvVar,
			Description: s.Description,
			Unsupported: s.Unsupported,
		})
	}

	groups := make([]ui.HelpFlagGroup, 0, len(order))
	for _, title := range order {
		groups = append(groups, ui.HelpFlagGroup{
			Title: title,
			Flags: byGroup[title],
		})
	}
	return groups
}
