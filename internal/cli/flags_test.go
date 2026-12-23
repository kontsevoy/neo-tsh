package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"neo-tsh/internal/ui"
)

func TestParseArgsGlobalBeforeAndAfterSubcommand(t *testing.T) {
	opts, err := ParseArgs([]string{
		"--proxy=host.example.com:8080,8023",
		"--insecure",
		"login",
		"--user=alice",
		"--ttl=120",
		"--request-roles=dev,ops",
		"--request-nowait",
		"-v",
		"leaf-cluster",
	})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}
	if opts.Command != "login" || opts.Proxy != "host.example.com:8080,8023" || !opts.Insecure ||
		opts.User != "alice" || opts.TTLDuration != 120*time.Minute ||
		len(opts.RequestRoles) != 2 || !opts.RequestNoWait || !opts.Verbose || opts.Cluster != "leaf-cluster" {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}

	// Negatable boolean flag --no-insecure overrides earlier --insecure.
	opts2, err := ParseArgs([]string{"login", "--insecure", "--no-insecure", "--no-enable-escape-sequences"})
	if err != nil {
		t.Fatalf("ParseArgs negatable failed: %v", err)
	}
	if opts2.Insecure || opts2.EnableEscapeSequences {
		t.Fatalf("expected negated booleans to be false: %+v", opts2)
	}
}

func TestParseArgsLogoutRejectsLoginOnlyFlags(t *testing.T) {
	if _, err := ParseArgs([]string{"logout", "--force"}); err == nil {
		t.Fatal("expected logout --force to fail")
	}
	if _, err := ParseArgs([]string{"logout", "extra-arg"}); err == nil {
		t.Fatal("expected logout with positional arg to fail")
	}
	opts, err := ParseArgs([]string{"--proxy=localhost:3080", "logout", "--debug"})
	if err != nil {
		t.Fatalf("logout with global flags failed: %v", err)
	}
	if opts.Command != "logout" || opts.Proxy != "localhost:3080" || !opts.Debug {
		t.Fatalf("unexpected logout opts: %+v", opts)
	}
}

func TestUnsupportedV1FlagsFailClosed(t *testing.T) {
	cases := [][]string{
		{"login", "--piv-slot=9d"},
		{"login", "--mfa-mode=sso"},
		{"login", "--relay=relay.example.com"},
		{"login", "--scope=prod"},
		{"login", "--callback=localhost:9999"},
	}
	for _, argv := range cases {
		opts, err := ParseArgs(argv)
		if err != nil {
			t.Fatalf("ParseArgs(%v) unexpected error: %v", argv, err)
		}
		if err := ValidateUnsupportedV1Flags(opts); err == nil {
			t.Fatalf("ValidateUnsupportedV1Flags(%v) expected error, got nil", argv)
		}
	}

	// v1.2 supported modes: passwordless, headless, cross-platform, platform, browser, otp, auto, and relay none/default.
	allowed := [][]string{
		{"login", "--auth=passwordless"},
		{"login", "--headless"},
		{"login", "--auth=headless"},
		{"login", "--mfa-mode=auto"},
		{"login", "--mfa-mode=cross-platform"},
		{"login", "--mfa-mode=platform"},
		{"login", "--mfa-mode=browser"},
		{"login", "--mfa-mode=otp"},
		{"login", "--relay=none"},
		{"login", "--relay=default"},
	}
	for _, argv := range allowed {
		opts, err := ParseArgs(argv)
		if err != nil {
			t.Fatalf("ParseArgs(%v) failed: %v", argv, err)
		}
		if err := ValidateUnsupportedV1Flags(opts); err != nil {
			t.Fatalf("expected %v to be allowed in v1.2, got: %v", argv, err)
		}
	}

	// Headless approver subcommand parsing.
	opts, err := ParseArgs([]string{"headless", "approve", "--proxy=teleport.example.com", "9d7b4e63-1500-57a1-a55e-dad53840796e"})
	if err != nil {
		t.Fatalf("ParseArgs headless approve failed: %v", err)
	}
	if opts.Command != "headless" || opts.HeadlessAction != "approve" || opts.HeadlessRequestID != "9d7b4e63-1500-57a1-a55e-dad53840796e" {
		t.Fatalf("unexpected headless approve opts: %+v", opts)
	}
}

func TestParseArgsSSHAndRemoteCommandPassThrough(t *testing.T) {
	opts, err := ParseArgs([]string{
		"--proxy=localhost:3080",
		"ssh",
		"-t",
		"-A",
		"-L", "8080:127.0.0.1:80",
		"-c", "local.teleport.test",
		"alice@harness-node",
		"ls", "-la", "--color=auto",
	})
	if err != nil {
		t.Fatalf("ParseArgs ssh failed: %v", err)
	}
	if opts.Command != "ssh" || !opts.TTY || !opts.TTYSet || !opts.ForwardAgent ||
		len(opts.Forwards) != 1 || opts.Forwards[0] != "8080:127.0.0.1:80" ||
		opts.Cluster != "local.teleport.test" || opts.SSHTarget != "alice@harness-node" {
		t.Fatalf("unexpected ssh opts: %+v", opts)
	}
	if len(opts.SSHCommand) != 3 || opts.SSHCommand[0] != "ls" || opts.SSHCommand[1] != "-la" || opts.SSHCommand[2] != "--color=auto" {
		t.Fatalf("remote command flags were not preserved verbatim: %v", opts.SSHCommand)
	}

	// Unsupported SSH flags fail closed.
	for _, argv := range [][]string{
		{"ssh", "-D", "1080", "alice@node"},
		{"ssh", "-R", "8080:localhost:80", "alice@node"},
		{"ssh", "-X", "alice@node"},
		{"ssh", "-f", "alice@node"},
		{"ssh", "--local", "alice@node", "echo hi"},
		{"ssh", "--invite=bob", "alice@node"},
	} {
		o, err := ParseArgs(argv)
		if err != nil {
			t.Fatalf("ParseArgs(%v) failed: %v", argv, err)
		}
		if err := ValidateUnsupportedV1Flags(o); err == nil {
			t.Fatalf("expected %v to fail closed as unsupported", argv)
		}
	}
}

func TestHelpRenderingPlainAndColor(t *testing.T) {
	for _, cmd := range []string{"", "login", "logout", "ssh", "status", "ls", "headless"} {
		var buf bytes.Buffer
		r := &ui.Renderer{Out: &buf, Err: &buf, Color: false, UTF8: true, Width: 86}
		r.RenderHelp(&buf, BuildHelpDoc(cmd))
		out := buf.String()
		if !strings.Contains(out, "USAGE") || !strings.Contains(out, "EXAMPLES") {
			t.Fatalf("help output for %q missing expected sections:\n%s", cmd, out)
		}
	}
}
