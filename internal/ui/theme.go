package ui

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// Palette defines the exact 4-color semantic color set from examples/terminal-colors.sh
// (not counting the terminal's default text color):
//   1. Error   — failures, error callout borders & titles, invalid/expired states
//   2. Warning — warnings, low TTL, insecure/ephemeral notices, <ARG> value hints, unsupported badges
//   3. Tip     — tips/suggestions, command names, CLI flags, brand glyph, URLs, prompts, spinners, ✓ status
//   4. Comment — comments, borders, dividers, label keys, defaults, $ENV_VAR, UUIDs, secondary metadata
type Palette struct {
	Error24, Error16     string
	Warning24, Warning16 string
	Tip24, Tip16         string
	Comment24, Comment16 string
}

// DarkPalette — Tokyo Night (dark background, default). Exact values from examples/terminal-colors.sh.
var DarkPalette = Palette{
	Error24:   "38;2;247;118;142", // #F7768E coral pink
	Error16:   "31",               // ANSI Red
	Warning24: "38;2;255;158;100", // #FF9E64 soft orange
	Warning16: "33",               // ANSI Yellow
	Tip24:     "38;2;122;162;247", // #7AA2F7 periwinkle blue
	Tip16:     "34",               // ANSI Blue
	Comment24: "38;2;125;135;171", // #7D87AB dusty blue-gray
	Comment16: "90",               // ANSI Bright Black / Gray
}

// LightPalette — Catppuccin Latte (light background). Exact values from examples/terminal-colors.sh.
var LightPalette = Palette{
	Error24:   "38;2;188;49;88",   // #BC3158 raspberry red
	Error16:   "31",               // ANSI Red
	Warning24: "38;2;171;80;15",   // #AB500F deep burnt orange
	Warning16: "33",               // ANSI Yellow/Orange
	Tip24:     "38;2;121;58;191",  // #793ABF violet
	Tip16:     "35",               // ANSI Magenta
	Comment24: "38;2;117;121;142", // #75798E muted blue-gray
	Comment16: "90",               // ANSI Bright Black / Gray
}

// Renderer provides adaptive, accessible terminal styling and layout helpers.
type Renderer struct {
	Out        io.Writer
	Err        io.Writer
	In         *os.File
	Color      bool
	TrueColor  bool
	Background Background
	Palette    Palette
	IsTTYOut   bool
	IsTTYErr   bool
	UTF8       bool
	Width      int
}

// NewRenderer detects terminal capabilities and background brightness from stdio and env.
func NewRenderer(in *os.File, out, errOut io.Writer) *Renderer {
	isTTYOut := isFileTTY(out)
	isTTYErr := isFileTTY(errOut)

	noColor := os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb")
	color := !noColor && (isTTYOut || isTTYErr)
	if os.Getenv("FORCE_COLOR") != "" && os.Getenv("FORCE_COLOR") != "0" {
		color = true
	}

	colorTerm := strings.ToLower(os.Getenv("COLORTERM"))
	termEnv := strings.ToLower(os.Getenv("TERM"))
	trueColor := color && (strings.Contains(colorTerm, "truecolor") ||
		strings.Contains(colorTerm, "24bit") ||
		strings.Contains(termEnv, "256color") ||
		strings.Contains(termEnv, "kitty") ||
		strings.Contains(termEnv, "wezterm") ||
		strings.Contains(termEnv, "ghostty") ||
		strings.Contains(termEnv, "alacritty"))

	bg := BackgroundDark
	if color {
		bg = DetectBackground(in, out, errOut)
	}
	pal := DarkPalette
	if bg == BackgroundLight {
		pal = LightPalette
	}

	return &Renderer{
		Out:        out,
		Err:        errOut,
		In:         in,
		Color:      color,
		TrueColor:  trueColor,
		Background: bg,
		Palette:    pal,
		IsTTYOut:   isTTYOut,
		IsTTYErr:   isTTYErr,
		UTF8:       detectUTF8(),
		Width:      detectWidth(out, errOut),
	}
}

func isFileTTY(w io.Writer) bool {
	if f, ok := w.(*os.File); ok {
		return term.IsTerminal(int(f.Fd()))
	}
	return false
}

func detectWidth(out, errOut io.Writer) int {
	for _, w := range []io.Writer{out, errOut} {
		if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
				if cols < 64 {
					return 64
				}
				if cols > 96 {
					return 96
				}
				return cols
			}
		}
	}
	return 86
}

func detectUTF8() bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		v := strings.ToUpper(os.Getenv(k))
		if v != "" {
			return strings.Contains(v, "UTF-8") || strings.Contains(v, "UTF8")
		}
	}
	return true
}

func (r *Renderer) palette() Palette {
	if r.Palette.Tip24 == "" {
		if r.Background == BackgroundLight {
			return LightPalette
		}
		return DarkPalette
	}
	return r.Palette
}

func (r *Renderer) colorize(code24, code16 string, bold bool, text string) string {
	if !r.Color || text == "" {
		return text
	}
	c := code16
	if r.TrueColor {
		c = code24
	}
	if bold {
		return "\x1b[1;" + c + "m" + text + "\x1b[0m"
	}
	return "\x1b[" + c + "m" + text + "\x1b[0m"
}

// --- Default terminal foreground (0 palette colors used) ---

func (r *Renderer) Bold(s string) string {
	if !r.Color || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

// --- Exact 4-color semantic methods (from examples/terminal-colors.sh) ---

// 1. Error: failures, error callout borders & titles, expired/invalid markers.
func (r *Renderer) Error(s string) string {
	p := r.palette()
	return r.colorize(p.Error24, p.Error16, false, s)
}

func (r *Renderer) ErrorBold(s string) string {
	p := r.palette()
	return r.colorize(p.Error24, p.Error16, true, s)
}

// 2. Warning: warnings, low TTL, insecure/ephemeral notices, argument hints, unsupported badges.
func (r *Renderer) Warning(s string) string {
	p := r.palette()
	return r.colorize(p.Warning24, p.Warning16, false, s)
}

func (r *Renderer) WarningBold(s string) string {
	p := r.palette()
	return r.colorize(p.Warning24, p.Warning16, true, s)
}

// 3. Tip: tips/suggestions, command names, CLI flags, brand glyph, URLs, prompts, spinners, ✓ status.
func (r *Renderer) Tip(s string) string {
	p := r.palette()
	return r.colorize(p.Tip24, p.Tip16, false, s)
}

func (r *Renderer) TipBold(s string) string {
	p := r.palette()
	return r.colorize(p.Tip24, p.Tip16, true, s)
}

// 4. Comment: comments, borders, dividers, label keys, defaults, $ENV_VAR, UUIDs, secondary metadata.
func (r *Renderer) Comment(s string) string {
	p := r.palette()
	return r.colorize(p.Comment24, p.Comment16, false, s)
}

// Pill renders a clean bracketed badge using Comment brackets + default Bold text.
func (r *Renderer) Pill(s string) string {
	if !r.Color {
		return "[" + s + "]"
	}
	return r.Comment("[") + r.Bold(s) + r.Comment("]")
}

// WarnPill renders a compact Warning-colored tag like "(unsupported in v1)".
func (r *Renderer) WarnPill(s string) string {
	return r.Warning("(" + s + ")")
}

// Semantic aliases mapped strictly onto the 4 palette colors (zero extra colors).
func (r *Renderer) Dim(s string) string         { return r.Comment(s) }
func (r *Renderer) Border(s string) string      { return r.Comment(s) }
func (r *Renderer) Primary(s string) string     { return r.Tip(s) }
func (r *Renderer) PrimaryBold(s string) string { return r.TipBold(s) }
func (r *Renderer) Success(s string) string     { return r.Tip(s) }
func (r *Renderer) SuccessBold(s string) string { return r.TipBold(s) }
func (r *Renderer) Accent(s string) string      { return r.TipBold(s) }
func (r *Renderer) Cyan(s string) string        { return r.Tip(s) }
func (r *Renderer) CyanBold(s string) string    { return r.TipBold(s) }
func (r *Renderer) Green(s string) string       { return r.Tip(s) }
func (r *Renderer) GreenBold(s string) string   { return r.TipBold(s) }
func (r *Renderer) Yellow(s string) string      { return r.Warning(s) }
func (r *Renderer) YellowBold(s string) string  { return r.WarningBold(s) }
func (r *Renderer) Red(s string) string         { return r.Error(s) }
func (r *Renderer) RedBold(s string) string     { return r.ErrorBold(s) }

// Glyphs adapt cleanly to UTF-8 vs ASCII environments.
func (r *Renderer) GlyphBrand() string {
	if r.UTF8 {
		return "◆"
	}
	return "*"
}

func (r *Renderer) GlyphOK() string {
	if r.UTF8 {
		return "✓"
	}
	return "OK"
}

func (r *Renderer) GlyphErr() string {
	if r.UTF8 {
		return "✗"
	}
	return "ERR"
}

func (r *Renderer) GlyphWarn() string {
	if r.UTF8 {
		return "▲"
	}
	return "!"
}

func (r *Renderer) GlyphArrow() string {
	if r.UTF8 {
		return "▸"
	}
	return ">"
}

func (r *Renderer) GlyphDot() string {
	if r.UTF8 {
		return "·"
	}
	return "-"
}

// VisibleWidth returns the rendered column width of s with ANSI escapes stripped.
func VisibleWidth(s string) int {
	plain := ansiEscapeRe.ReplaceAllString(s, "")
	return utf8.RuneCountInString(plain)
}

// PadRight pads s with spaces so its visible width is at least width.
func PadRight(s string, width int) string {
	w := VisibleWidth(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

// WrapText wraps plain text cleanly to maxWidth columns.
func WrapText(text string, maxWidth int) []string {
	if maxWidth < 16 {
		maxWidth = 16
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := words[0]
	for _, w := range words[1:] {
		if utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) <= maxWidth {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	lines = append(lines, cur)
	return lines
}

// FormatDurationHuman formats a remaining duration nicely (e.g. "11h 59m" or "42m 10s").
func FormatDurationHuman(d int64) string {
	if d <= 0 {
		return "expired"
	}
	hours := d / 3600
	mins := (d % 3600) / 60
	secs := d % 60
	switch {
	case hours >= 24:
		days := hours / 24
		remH := hours % 24
		return fmt.Sprintf("%dd %dh", days, remH)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}
