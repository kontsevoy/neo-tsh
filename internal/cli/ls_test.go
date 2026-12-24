package cli

import (
	"bytes"
	"strings"
	"testing"

	"neo-tsh/internal/protocol"
	"neo-tsh/internal/ui"
)

func TestLSArgParsingAndFilters(t *testing.T) {
	opts, err := ParseArgs([]string{
		"ls", "-v", "-f", "json", "-c", "leaf.test", "-R",
		"--search=web,\"my phrase\",api",
		"--query=labels[\"env\"] == \"prod\"",
		"env=prod,role=web",
	})
	if err != nil {
		t.Fatalf("ParseArgs ls failed: %v", err)
	}
	if opts.Command != "ls" || !opts.Verbose || opts.LSFormat != "json" ||
		opts.Cluster != "leaf.test" || !opts.LSAll || opts.LSLabels != "env=prod,role=web" {
		t.Fatalf("unexpected ls opts: %+v", opts)
	}

	labels, err := parseLabelsArg(opts.LSLabels)
	if err != nil || labels["env"] != "prod" || labels["role"] != "web" {
		t.Fatalf("parseLabelsArg = %v err=%v", labels, err)
	}
	if _, err := parseLabelsArg("badlabel"); err == nil {
		t.Fatal("expected invalid label without '=' to fail")
	}

	kws := parseSearchKeywords(opts.LSSearch)
	if len(kws) != 3 || kws[0] != "web" || kws[1] != "my phrase" || kws[2] != "api" {
		t.Fatalf("parseSearchKeywords = %#v", kws)
	}

	if _, err := ParseArgs([]string{"ls", "-f", "xml"}); err == nil {
		t.Fatal("expected invalid -f xml for ls to fail")
	}
}

func TestLSRenderingTableAndEmptyState(t *testing.T) {
	var buf bytes.Buffer
	r := &ui.Renderer{
		Out:        &buf,
		Err:        &buf,
		Color:      true,
		TrueColor:  true,
		Background: ui.BackgroundDark,
		Palette:    ui.DarkPalette,
		UTF8:       true,
		Width:      86,
	}

	res := lsClusterResult{
		Cluster:   "local.teleport.test",
		ProxyAddr: "localhost:3080",
		Nodes: []protocol.NodeInfo{
			{
				UUID:     "node-uuid-1",
				Hostname: "prod-web-01",
				Addr:     "10.0.1.12:3022",
				Labels: map[string]string{
					"env":                           "prod",
					"aws/account":                   "123456",
					"teleport.internal/resource-id": "abc",
					"teleport.dev/origin":           "dynamic",
					"teleport.hidden/secret":        "xyz",
				},
				Logins: []string{"root", "ubuntu", "-teleport-internal-join"},
			},
			{
				UUID:      "node-uuid-2",
				Hostname:  "db-primary",
				UseTunnel: true,
				Labels:    map[string]string{"env": "prod", "role": "postgres"},
				Logins:    []string{"postgres"},
			},
		},
	}

	renderClusterNodes(r, res, false, "")
	out := buf.String()
	if !strings.Contains(out, "prod-web-01") || !strings.Contains(out, "db-primary") || !strings.Contains(out, "tunnel") || !strings.Contains(out, "2 nodes") {
		t.Fatalf("unexpected default table output:\n%s", out)
	}
	// Non-verbose output MUST hide teleport.{dev,hidden,internal}/ labels while preserving plain & other namespaced labels.
	for _, hidden := range []string{"teleport.internal/", "teleport.dev/", "teleport.hidden/"} {
		if strings.Contains(out, hidden) {
			t.Fatalf("default ls table leaked internal label %q:\n%s", hidden, out)
		}
	}
	if !strings.Contains(out, "aws/account") || !strings.Contains(out, "env") {
		t.Fatalf("default ls table missing expected user/namespaced labels:\n%s", out)
	}
	// Verify plain label ("env") sorts before namespaced label ("aws/account").
	if strings.Index(out, "env") > strings.Index(out, "aws/account") {
		t.Fatalf("expected plain label 'env' before namespaced label 'aws/account':\n%s", out)
	}

	// Verbose view includes UUIDs, logins, AND teleport.{dev,hidden,internal}/ labels grouped last.
	buf.Reset()
	renderClusterNodes(r, res, true, "labels: env=prod")
	vout := buf.String()
	if !strings.Contains(vout, "node-uuid-1") || !strings.Contains(vout, "ubuntu") || strings.Contains(vout, "-teleport-internal-join") {
		t.Fatalf("unexpected verbose table output:\n%s", vout)
	}
	for _, shown := range []string{"teleport.internal/resource-id=abc", "teleport.dev/origin=dynamic", "teleport.hidden/secret=xyz"} {
		if !strings.Contains(vout, shown) {
			t.Fatalf("verbose ls output missing internal label %q:\n%s", shown, vout)
		}
	}

	// Empty state renders clean card
	buf.Reset()
	renderClusterNodes(r, lsClusterResult{Cluster: "local.teleport.test"}, false, "labels: env=staging")
	if !strings.Contains(buf.String(), "No nodes found") || !strings.Contains(buf.String(), "env=staging") {
		t.Fatalf("unexpected empty state output:\n%s", buf.String())
	}
}
