package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"neo-tsh/internal/ui"
)

const Version = "0.1.0-neo"

// Options holds all parsed CLI arguments for neo-login (exact tsh login / tsh logout parity).
type Options struct {
	Command  string // "login", "logout", "version", "help"
	ShowHelp bool

	// Global flags (shared by login and logout)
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

	// Positional argument for login: [<cluster>]
	Cluster string

	// Subcommand arguments for headless: approve|deny <request-id>
	HeadlessAction    string
	HeadlessRequestID string
}

type flagKind int

const (
	flagString flagKind = iota
	flagBool
	flagStringSlice
)

type flagSpec struct {
	Group       string
	Short       string
	Long        string
	Kind        flagKind
	Negatable   bool
	ValueHint   string
	Default     string
	EnvVar      string
	Description string
	LoginOnly   bool
	Unsupported bool
	Set         func(opts *Options, val string, boolVal bool) error
}

func defaultOptions() *Options {
	opts := &Options{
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
	}
	return opts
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
			Negatable:   true,
			LoginOnly:   true,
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
			ValueHint:   "KUBE-CLUSTER",
			LoginOnly:   true,
			Description: "Name of the Kubernetes cluster to include in the issued certificate.",
			Set:         func(o *Options, v string, _ bool) error { o.KubeCluster = v; return nil },
		},

		// --- Output & Keys ---
		{
			Group:       "Output & Keys",
			Short:       "o",
			Long:        "out",
			Kind:        flagString,
			ValueHint:   "OUT",
			LoginOnly:   true,
			Description: "Write credentials to an identity file instead of updating ~/.tsh.",
			Set:         func(o *Options, v string, _ bool) error { o.Out = v; return nil },
		},
		{
			Group:       "Output & Keys",
			Short:       "f",
			Long:        "format",
			Kind:        flagString,
			ValueHint:   "FORMAT",
			Default:     "file",
			LoginOnly:   true,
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
			Negatable:   true,
			LoginOnly:   true,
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
			ValueHint:   "ROLES",
			LoginOnly:   true,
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
			ValueHint:   "REASON",
			LoginOnly:   true,
			Description: "Reason for requesting additional roles.",
			Set:         func(o *Options, v string, _ bool) error { o.RequestReason = v; return nil },
		},
		{
			Group:       "Access Requests",
			Long:        "request-reviewers",
			Kind:        flagStringSlice,
			ValueHint:   "REVIEWERS",
			LoginOnly:   true,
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
			Negatable:   true,
			LoginOnly:   true,
			Description: "Finish without waiting for access request approval.",
			Set:         func(o *Options, _ string, b bool) error { o.RequestNoWait = b; return nil },
		},
		{
			Group:       "Access Requests",
			Long:        "request-id",
			Kind:        flagString,
			ValueHint:   "REQUEST-ID",
			LoginOnly:   true,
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
			Description: "Override loopback host:port used for the local SSO callback listener.",
			Set:         func(o *Options, v string, _ bool) error { o.BindAddr = v; return nil },
		},
		{
			Group:       "Browser & SSO",
			Long:        "callback",
			Kind:        flagString,
			ValueHint:   "HOST:PORT",
			Description: "Override base host:port in the SSO callback URL. Requires --bind-addr.",
			Set:         func(o *Options, v string, _ bool) error { o.Callback = v; return nil },
		},
		{
			Group:       "Browser & SSO",
			Long:        "browser",
			Kind:        flagString,
			ValueHint:   "BROWSER",
			LoginOnly:   true,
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
			Description: "Preferred MFA mode: auto, cross-platform, platform, browser, or otp (sso unsupported in v1.1).",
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
			Negatable:   true,
			LoginOnly:   true,
			Description: "Show extended certificate, OID, and storage path details.",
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
			Description: "Accepted for tsh compatibility (applies to SSH sessions).",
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
			Long:        "relay",
			Kind:        flagString,
			ValueHint:   "RELAY",
			EnvVar:      "TELEPORT_RELAY",
			Unsupported: true,
			Description: "Teleport relay address (none/default accepted; custom relays unsupported in v1).",
			Set:         func(o *Options, v string, _ bool) error { o.Relay = v; return nil },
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
			ValueHint:   "SCOPE",
			LoginOnly:   true,
			Unsupported: true,
			Description: "Pin credentials to a Teleport scope.",
			Set:         func(o *Options, v string, _ bool) error { o.Scope = v; o.ScopeSet = true; return nil },
		},
	}
}

// ParseArgs parses neo-login CLI arguments, supporting global flags both before and
// after the subcommand, exact tsh flag names, and --[no-] boolean negation.
func ParseArgs(args []string) (*Options, error) {
	opts := defaultOptions()
	specs := allFlagSpecs()

	byLong := make(map[string]*flagSpec, len(specs))
	byShort := make(map[string]*flagSpec)
	for i := range specs {
		byLong[specs[i].Long] = &specs[i]
		if specs[i].Short != "" {
			byShort[specs[i].Short] = &specs[i]
		}
	}

	var positionals []string
	var usedLoginOnly []string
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

		if arg == "--version" {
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
			spec := byLong[name]
			if spec == nil && strings.HasPrefix(name, "no-") {
				if cand := byLong[strings.TrimPrefix(name, "no-")]; cand != nil && cand.Negatable {
					spec = cand
					negated = true
				}
			}
			if spec == nil {
				return nil, fmt.Errorf("unknown flag --%s (run with --help to see available flags)", name)
			}

			if spec.LoginOnly {
				usedLoginOnly = append(usedLoginOnly, "--"+spec.Long)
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

		// Short flag: -l, -l=val, -l val, -d, -v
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
				// Support attached value like -o/tmp/id or -lroot or combined -dv
				first := raw[:1]
				if s := byShort[first]; s != nil && s.Kind != flagBool {
					name = first
					eqVal = raw[1:]
					hasEq = true
				}
			}

			spec := byShort[name]
			if spec == nil {
				// Check combined boolean short flags like -dv
				if !hasEq && len(raw) > 1 {
					allBool := true
					for _, ch := range raw {
						s := byShort[string(ch)]
						if s == nil || s.Kind != flagBool {
							allBool = false
							break
						}
					}
					if allBool {
						for _, ch := range raw {
							s := byShort[string(ch)]
							if s.LoginOnly {
								usedLoginOnly = append(usedLoginOnly, "-"+s.Short)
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

			if spec.LoginOnly {
				usedLoginOnly = append(usedLoginOnly, "-"+spec.Short)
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
			case "login", "logout", "headless", "version", "help":
				opts.Command = arg
				continue
			default:
				return nil, fmt.Errorf("unknown command %q (expected 'login', 'logout', or 'headless'; run with --help)", arg)
			}
		}

		positionals = append(positionals, arg)
	}

	if opts.Command == "help" {
		opts.ShowHelp = true
		opts.Command = ""
		if len(positionals) > 0 {
			switch positionals[0] {
			case "login", "logout", "headless":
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

	switch opts.Command {
	case "login":
		if len(positionals) > 1 {
			return nil, fmt.Errorf("unexpected extra arguments: %s (expected at most one [<cluster>])", strings.Join(positionals[1:], " "))
		}
		if len(positionals) == 1 {
			opts.Cluster = positionals[0]
		}
	case "logout":
		if len(usedLoginOnly) > 0 {
			return nil, fmt.Errorf("flag %s is only valid with 'login', not 'logout'", usedLoginOnly[0])
		}
		if len(positionals) > 0 {
			return nil, fmt.Errorf("'logout' does not take positional arguments (got %q)", positionals[0])
		}
	case "headless":
		if len(positionals) == 0 {
			opts.ShowHelp = true
			return opts, nil
		}
		if len(positionals) != 2 || (positionals[0] != "approve" && positionals[0] != "deny") {
			return nil, fmt.Errorf("usage: neo-login headless <approve|deny> [<flags>] <request-id>")
		}
		opts.HeadlessAction = positionals[0]
		opts.HeadlessRequestID = positionals[1]
	}

	return opts, nil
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
	return nil
}

// UnsupportedError signals a parsed compatibility flag that is intentionally unsupported in v1.
type UnsupportedError struct {
	Feature string
	Reason  string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("%s is not supported in v1: %s", e.Feature, e.Reason)
}

// BuildHelpDoc generates structured HelpDoc for root, login, logout, or headless.
func BuildHelpDoc(command string) ui.HelpDoc {
	switch command {
	case "login":
		return buildLoginHelp()
	case "logout":
		return buildLogoutHelp()
	case "headless":
		return buildHeadlessHelp()
	default:
		return buildRootHelp()
	}
}

func buildRootHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-login",
		Version: "v" + Version,
		Summary: "A crisp, minimal Teleport authentication CLI with full tsh login/logout flag parity.",
		Usage: []string{
			"neo-login login [<flags>] [<cluster>]",
			"neo-login logout [<flags>]",
			"neo-login headless <approve|deny> [<flags>] <request-id>",
		},
		Commands: []ui.HelpItem{
			{Name: "login", Description: "Log in to a Teleport cluster and retrieve short-lived SSH & TLS certificates."},
			{Name: "logout", Description: "Delete stored cluster certificates, keys, and active profiles."},
			{Name: "headless", Description: "Approve or deny pending headless CLI login requests via WebAuthn MFA."},
			{Name: "version", Description: "Print neo-login version information."},
			{Name: "help", Description: "Show help for a command (e.g. 'neo-login help login')."},
		},
		Notes: []string{
			"Global flags (--proxy, --user, --insecure, etc.) may be placed before or after the subcommand.",
			"Credentials are stored in ~/.tsh (or $TELEPORT_HOME) in full tsh-compatible format with 0600 key permissions.",
			"TLS routing (proxy_listener_mode: multiplex) is required; legacy separate-port clusters fail closed.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Log in to a cluster using local auth + TOTP", Command: "neo-login login --proxy=teleport.example.com --user=alice"},
			{Comment: "Log in to a local test cluster with self-signed TLS", Command: "neo-login login --proxy=localhost:3080 --user=alice --insecure"},
			{Comment: "Log out and wipe all stored session credentials", Command: "neo-login logout"},
		},
		Footer: "Run 'neo-login login --help' or 'neo-login logout --help' for full flag reference.",
	}
}

func buildLoginHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-login login",
		Version: "v" + Version,
		Summary: "Log in to a Teleport cluster and retrieve short-lived session certificates.",
		Usage: []string{
			"neo-login login [<flags>] [<cluster>]",
			"neo-login [<flags>] login [<cluster>]",
		},
		Args: []ui.HelpItem{
			{Name: "[<cluster>]", Description: "Specify the Teleport cluster (root or leaf) to connect to."},
		},
		FlagGroups: groupFlags(true),
		Notes: []string{
			"The proxy address format is host[:https_port[,ssh_proxy_port]] (defaults to port 443).",
			"Local authentication supports TOTP, direct FIDO2/WebAuthn security keys (pure-Go CTAP2), Browser MFA (--mfa-mode=browser), and passwordless (--auth=passwordless).",
			"SSO authentication (OIDC, SAML, GitHub) uses a one-time loopback callback encrypted with AES-256-GCM.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Use custom HTTPS port 8080 and SSH proxy port 8023", Command: "neo-login --proxy=host.example.com:8080,8023 login"},
			{Comment: "Log in with WebAuthn via Browser MFA (passkeys or security keys)", Command: "neo-login login --proxy=host.example.com --mfa-mode=browser"},
			{Comment: "Log in passwordless with a FIDO2 discoverable security key", Command: "neo-login login --proxy=host.example.com --auth=passwordless"},
			{Comment: "Switch to cluster \"two\" using existing valid credentials", Command: "neo-login login two"},
			{Comment: "Log in with a 2-hour TTL and request an elevated role", Command: "neo-login login --proxy=host.example.com --ttl=120 --request-roles=dba --request-reason=\"incident\""},
			{Comment: "Export an OpenSSH keypair and certificate to a custom path", Command: "neo-login login --proxy=host.example.com -o ./id_teleport -f openssh"},
		},
		Footer: "Environment variables like $TELEPORT_PROXY, $TELEPORT_USER, and $TELEPORT_HOME are honored automatically.",
	}
}

func buildLogoutHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-login logout",
		Version: "v" + Version,
		Summary: "Delete stored Teleport cluster certificates, private keys, and active profiles.",
		Usage: []string{
			"neo-login logout [<flags>]",
			"neo-login [<flags>] logout",
		},
		FlagGroups: groupFlags(false),
		Notes: []string{
			"Without --proxy, logout removes all stored profiles and credentials under ~/.tsh (or $TELEPORT_HOME).",
			"With --proxy, logout removes only credentials for that specific proxy and preserves other profiles.",
			"Any matching Teleport SSH keys loaded in ssh-agent ($SSH_AUTH_SOCK) are also removed.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Log out of all clusters and delete all cached keys", Command: "neo-login logout"},
			{Comment: "Log out of a single proxy only", Command: "neo-login logout --proxy=localhost:3080"},
		},
	}
}

func buildHeadlessHelp() ui.HelpDoc {
	return ui.HelpDoc{
		Brand:   "neo-login headless",
		Version: "v" + Version,
		Summary: "Approve or deny pending headless CLI authentication requests from an authenticated workstation.",
		Usage: []string{
			"neo-login headless approve [<flags>] <request-id>",
			"neo-login headless deny [<flags>] <request-id>",
		},
		Args: []ui.HelpItem{
			{Name: "<request-id>", Description: "UUID displayed on the remote headless machine."},
		},
		Notes: []string{
			"Requires an active authenticated local-user session (run 'neo-login login' first).",
			"Approving always displays the request ID and remote client IP, asks for confirmation, and requires a fresh WebAuthn security key touch.",
			"Denying requires no MFA and immediately fails the remote headless login request.",
		},
		Examples: []ui.HelpExample{
			{Comment: "Approve a pending headless login request with your security key", Command: "neo-login headless approve --proxy=teleport.example.com 9d7b4e63-1500-57a1-a55e-dad53840796e"},
			{Comment: "Deny an unexpected headless login request", Command: "neo-login headless deny 9d7b4e63-1500-57a1-a55e-dad53840796e"},
		},
	}
}

func groupFlags(includeLoginOnly bool) []ui.HelpFlagGroup {
	specs := allFlagSpecs()
	order := []string{}
	byGroup := map[string][]ui.HelpFlag{}

	for _, s := range specs {
		if s.LoginOnly && !includeLoginOnly {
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
