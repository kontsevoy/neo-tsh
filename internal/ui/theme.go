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

// Renderer provides adaptive, accessible terminal styling and layout helpers.
type Renderer struct {
	Out       io.Writer
	Err       io.Writer
	In        *os.File
	Color     bool
	TrueColor bool
	IsTTYOut  bool
	IsTTYErr  bool
	UTF8      bool
	Width     int
}

// NewRenderer detects terminal capabilities from stdio and environment variables.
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

	width := detectWidth(out, errOut)
	utf8OK := detectUTF8()

	return &Renderer{
		Out:       out,
		Err:       errOut,
		In:        in,
		Color:     color,
		TrueColor: trueColor,
		IsTTYOut:  isTTYOut,
		IsTTYErr:  isTTYErr,
		UTF8:      utf8OK,
		Width:     width,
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

// Color primitives (TrueColor with clean ANSI 16-color fallback).
func (r *Renderer) wrap(code24, code16, text string) string {
	if !r.Color || text == "" {
		return text
	}
	if r.TrueColor {
		return "\x1b[" + code24 + "m" + text + "\x1b[0m"
	}
	return "\x1b[" + code16 + "m" + text + "\x1b[0m"
}

func (r *Renderer) Bold(s string) string {
	if !r.Color || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

func (r *Renderer) Dim(s string) string {
	return r.wrap("38;2;128;139;158", "2", s)
}

func (r *Renderer) Accent(s string) string {
	return r.wrap("1;38;2;124;111;247", "1;35", s)
}

func (r *Renderer) Cyan(s string) string {
	return r.wrap("38;2;56;189;248", "36", s)
}

func (r *Renderer) CyanBold(s string) string {
	return r.wrap("1;38;2;56;189;248", "1;36", s)
}

func (r *Renderer) Green(s string) string {
	return r.wrap("38;2;52;211;153", "32", s)
}

func (r *Renderer) GreenBold(s string) string {
	return r.wrap("1;38;2;52;211;153", "1;32", s)
}

func (r *Renderer) Yellow(s string) string {
	return r.wrap("38;2;251;191;36", "33", s)
}

func (r *Renderer) YellowBold(s string) string {
	return r.wrap("1;38;2;251;191;36", "1;33", s)
}

func (r *Renderer) Red(s string) string {
	return r.wrap("38;2;251;113;133", "31", s)
}

func (r *Renderer) RedBold(s string) string {
	return r.wrap("1;38;2;251;113;133", "1;31", s)
}

func (r *Renderer) Border(s string) string {
	return r.wrap("38;2;88;101;122", "90", s)
}

func (r *Renderer) Pill(s string) string {
	if !r.Color {
		return "[" + s + "]"
	}
	if r.TrueColor {
		return "\x1b[38;2;226;232;240;48;2;51;65;85m " + s + " \x1b[0m"
	}
	return "\x1b[1;36m[" + s + "]\x1b[0m"
}

func (r *Renderer) AccentPill(s string) string {
	if !r.Color {
		return "[" + s + "]"
	}
	if r.TrueColor {
		return "\x1b[1;38;2;255;255;255;48;2;99;102;241m " + s + " \x1b[0m"
	}
	return "\x1b[1;35m[" + s + "]\x1b[0m"
}

func (r *Renderer) WarnPill(s string) string {
	if !r.Color {
		return "(" + s + ")"
	}
	if r.TrueColor {
		return "\x1b[38;2;251;191;36m(" + s + ")\x1b[0m"
	}
	return "\x1b[33m(" + s + ")\x1b[0m"
}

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
