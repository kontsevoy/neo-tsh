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

// Palette defines the strict 4-color semantic color set (excluding default terminal foreground).
// Every color represents one consistent semantic role:
//   1. Primary — brand glyph, subcommands, CLI flags, URLs, prompts, spinners
//   2. Success — completed steps, active/logged-in status, healthy cert validity
//   3. Tip     — tips/hints, warnings, argument value placeholders, unsupported badges
//   4. Error   — failures, error callout borders & titles
type Palette struct {
	Primary24, Primary16 string
	Success24, Success16 string
	Tip24, Tip16         string
	Error24, Error16     string
}

// DarkPalette is tuned for high legibility on dark terminal backgrounds.
var DarkPalette = Palette{
	Primary24: "38;2;56;189;248",  // Sky Cyan (#38BDF8)
	Primary16: "36",               // ANSI Cyan
	Success24: "38;2;52;211;153",  // Emerald (#34D399)
	Success16: "32",               // ANSI Green
	Tip24:     "38;2;251;191;36",  // Amber (#FBBF24)
	Tip16:     "33",               // ANSI Yellow
	Error24:   "38;2;251;113;133", // Coral Red (#FB7185)
	Error16:   "31",               // ANSI Red
}

// LightPalette is tuned for strong contrast on light terminal backgrounds.
var LightPalette = Palette{
	Primary24: "38;2;3;105;161", // Deep Cobalt (#0369A1)
	Primary16: "34",             // ANSI Blue
	Success24: "38;2;4;120;87",  // Forest Green (#047857)
	Success16: "32",             // ANSI Green
	Tip24:     "38;2;180;83;9",  // Deep Ochre (#B45309)
	Tip16:     "33",             // ANSI Yellow/Brown
	Error24:   "38;2;190;18;60", // Deep Crimson (#BE123C)
	Error16:   "31",             // ANSI Red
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
	if r.Palette.Primary24 == "" {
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

// --- Default terminal foreground attributes (0 palette colors used) ---

func (r *Renderer) Bold(s string) string {
	if !r.Color || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

// Dim uses ANSI faint (\x1b[2m) on the terminal's own default foreground color,
// adapting cleanly to both dark and light backgrounds without consuming a palette color.
func (r *Renderer) Dim(s string) string {
	if !r.Color || s == "" {
		return s
	}
	return "\x1b[2m" + s + "\x1b[0m"
}

// Border uses ANSI faint on default text for hairline box borders and dividers.
func (r *Renderer) Border(s string) string {
	return r.Dim(s)
}

// --- Strict 4-color semantic methods ---

// 1. Primary: brand glyph, subcommands, CLI flags, URLs, prompts, spinners.
func (r *Renderer) Primary(s string) string {
	p := r.palette()
	return r.colorize(p.Primary24, p.Primary16, false, s)
}

func (r *Renderer) PrimaryBold(s string) string {
	p := r.palette()
	return r.colorize(p.Primary24, p.Primary16, true, s)
}

// 2. Success: completed steps, active/logged-in titles, healthy validity.
func (r *Renderer) Success(s string) string {
	p := r.palette()
	return r.colorize(p.Success24, p.Success16, false, s)
}

func (r *Renderer) SuccessBold(s string) string {
	p := r.palette()
	return r.colorize(p.Success24, p.Success16, true, s)
}

// 3. Tip / Warning: tips/hints, warnings, value placeholders, expiring TTL, unsupported badges.
func (r *Renderer) Tip(s string) string {
	p := r.palette()
	return r.colorize(p.Tip24, p.Tip16, false, s)
}

func (r *Renderer) TipBold(s string) string {
	p := r.palette()
	return r.colorize(p.Tip24, p.Tip16, true, s)
}

// 4. Error: failures, error titles & borders.
func (r *Renderer) Error(s string) string {
	p := r.palette()
	return r.colorize(p.Error24, p.Error16, false, s)
}

func (r *Renderer) ErrorBold(s string) string {
	p := r.palette()
	return r.colorize(p.Error24, p.Error16, true, s)
}

// Pill renders a clean bracketed badge using default foreground + faint brackets (0 extra colors).
func (r *Renderer) Pill(s string) string {
	if !r.Color {
		return "[" + s + "]"
	}
	return r.Dim("[") + r.Bold(s) + r.Dim("]")
}

// WarnPill renders a compact Tip-colored tag like "(unsupported in v1)".
func (r *Renderer) WarnPill(s string) string {
	return r.Tip("(" + s + ")")
}

// Compatibility aliases mapped strictly onto the 4 semantic colors so all existing
// call sites stay within the 4-color budget.
func (r *Renderer) Accent(s string) string    { return r.PrimaryBold(s) }
func (r *Renderer) Cyan(s string) string      { return r.Primary(s) }
func (r *Renderer) CyanBold(s string) string  { return r.PrimaryBold(s) }
func (r *Renderer) Green(s string) string     { return r.Success(s) }
func (r *Renderer) GreenBold(s string) string { return r.SuccessBold(s) }
func (r *Renderer) Yellow(s string) string    { return r.Tip(s) }
func (r *Renderer) YellowBold(s string) string { return r.TipBold(s) }
func (r *Renderer) Red(s string) string       { return r.Error(s) }
func (r *Renderer) RedBold(s string) string   { return r.ErrorBold(s) }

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
