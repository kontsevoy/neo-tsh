package ui

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestParseColorFGBG(t *testing.T) {
	cases := []struct {
		env    string
		wantBG Background
		wantOK bool
	}{
		{"15;0", BackgroundDark, true},
		{"7;0", BackgroundDark, true},
		{"15;8", BackgroundDark, true},
		{"0;15", BackgroundLight, true},
		{"0;default;7", BackgroundLight, true},
		{"", BackgroundDark, false},
		{"not-a-number", BackgroundDark, false},
	}
	for _, tc := range cases {
		bg, ok := parseColorFGBG(tc.env)
		if ok != tc.wantOK || (ok && bg != tc.wantBG) {
			t.Fatalf("parseColorFGBG(%q) = (%v, %v), want (%v, %v)", tc.env, bg, ok, tc.wantBG, tc.wantOK)
		}
	}
}

func TestParseOSC11Response(t *testing.T) {
	cases := []struct {
		resp   string
		wantBG Background
		wantOK bool
	}{
		{"\x1b]11;rgb:ffff/ffff/ffff\x07", BackgroundLight, true},
		{"\x1b]11;rgb:f8f8/f9f9/fafa\x1b\\", BackgroundLight, true},
		{"\x1b]11;rgb:0000/0000/0000\x07", BackgroundDark, true},
		{"\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\", BackgroundDark, true},
		{"\x1b]11;rgb:ff/ff/ff\x07", BackgroundLight, true},
		{"\x1b]11;rgb:10/10/10\x07", BackgroundDark, true},
		{"garbage", BackgroundDark, false},
	}
	for _, tc := range cases {
		bg, ok := parseOSC11Response(tc.resp)
		if ok != tc.wantOK || (ok && bg != tc.wantBG) {
			t.Fatalf("parseOSC11Response(%q) = (%v, %v), want (%v, %v)", tc.resp, bg, ok, tc.wantBG, tc.wantOK)
		}
	}
}

// TestStrictFourColorBudget verifies that across both Dark and Light palettes (TrueColor and 16-color),
// all UI components combined NEVER emit more than 4 distinct ANSI colors (excluding default text bold/dim/reset).
func TestStrictFourColorBudget(t *testing.T) {
	sgrRe := regexp.MustCompile(`\x1b\[([0-9;]+)m`)

	for _, tc := range []struct {
		name      string
		bg        Background
		pal       Palette
		trueColor bool
	}{
		{"dark-truecolor", BackgroundDark, DarkPalette, true},
		{"light-truecolor", BackgroundLight, LightPalette, true},
		{"dark-ansi16", BackgroundDark, DarkPalette, false},
		{"light-ansi16", BackgroundLight, LightPalette, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			r := &Renderer{
				Out:        &buf,
				Err:        &buf,
				Color:      true,
				TrueColor:  tc.trueColor,
				Background: tc.bg,
				Palette:    tc.pal,
				UTF8:       true,
				Width:      86,
			}

			// Exercise every UI element: help, steps, pills, cards, errors with hints.
			r.RenderHelp(&buf, HelpDoc{
				Brand:   "neo-tsh",
				Version: "v0.2.0",
				Summary: "Summary line",
				Usage:   []string{"neo-tsh login [<flags>] [<cluster>]"},
				Commands: []HelpItem{
					{Name: "login", Description: "Log in"},
				},
				Args: []HelpItem{
					{Name: "[<cluster>]", Description: "Target cluster"},
				},
				FlagGroups: []HelpFlagGroup{
					{
						Title: "Flags",
						Flags: []HelpFlag{
							{Short: "p", Long: "proxy", ValueHint: "PROXY", EnvVar: "TELEPORT_PROXY", Description: "Proxy addr"},
							{Long: "piv-slot", ValueHint: "SLOT", Unsupported: true, Description: "PIV slot"},
						},
					},
				},
				Examples: []HelpExample{{Comment: "Example", Command: "neo-tsh login --proxy=host"}},
			})
			r.StepOK("Connected", "v18.11.16")
			r.StepWarn("Insecure", "TLS skip")
			r.StepInfo("Key detected", "YubiKey 5")
			r.RenderBox(&buf, r.GlyphOK()+" Logged in", r.SuccessBold, r.Border, r.RenderKVLines([]KV{
				{Key: "Roles", Value: r.Pill("dev-ssh")},
				{Key: "Proxy", Value: r.Primary("localhost:3080")},
			}))
			r.RenderError("Auth failed", "invalid credentials", "Check password and OTP.")

			// Extract distinct foreground color codes (stripping leading bold "1;" and ignoring reset "0", bold "1").
			colors := map[string]bool{}
			for _, m := range sgrRe.FindAllStringSubmatch(buf.String(), -1) {
				code := m[1]
				if code == "0" || code == "1" {
					continue
				}
				code = strings.TrimPrefix(code, "1;")
				colors[code] = true
			}
			if len(colors) > 4 {
				t.Fatalf("exceeded 4-color budget (%d colors used): %v", len(colors), colors)
			}
			if len(colors) != 4 {
				t.Fatalf("expected all 4 palette colors to be exercised, got %d: %v", len(colors), colors)
			}
			if tc.trueColor {
				for _, want := range []string{tc.pal.Error24, tc.pal.Warning24, tc.pal.Tip24, tc.pal.Comment24} {
					if !colors[want] {
						t.Fatalf("expected exact examples/terminal-colors.sh color %q in output, got %v", want, colors)
					}
				}
			}
		})
	}
}

func TestNoColorEmitsZeroANSI(t *testing.T) {
	var buf bytes.Buffer
	r := &Renderer{Out: &buf, Err: &buf, Color: false, UTF8: true, Width: 86}
	r.StepOK("OK", "detail")
	r.RenderError("Err", "msg", "hint")
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected zero ANSI escapes when Color=false, got:\n%q", buf.String())
	}
}
