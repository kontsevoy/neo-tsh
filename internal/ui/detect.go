package ui

import (
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Background represents the detected terminal background brightness.
type Background int

const (
	BackgroundDark Background = iota
	BackgroundLight
)

func (b Background) String() string {
	if b == BackgroundLight {
		return "light"
	}
	return "dark"
}

const osc11Timeout = 50 * time.Millisecond

// DetectBackground detects whether the terminal has a dark or light background at startup.
// Defaults to BackgroundDark when detection is unavailable or times out.
func DetectBackground(in *os.File, out, errOut io.Writer) Background {
	// 1. Check standard COLORFGBG env var (iTerm2, Konsole, rxvt, etc.).
	if bg, ok := parseColorFGBG(os.Getenv("COLORFGBG")); ok {
		return bg
	}

	// 2. Query terminal via OSC 11 only when both stdin and a stdio output are interactive TTYs.
	if in == nil || !isFileTTY(in) {
		return BackgroundDark
	}
	var ttyOut *os.File
	if f, ok := errOut.(*os.File); ok && isFileTTY(f) {
		ttyOut = f
	} else if f, ok := out.(*os.File); ok && isFileTTY(f) {
		ttyOut = f
	}
	if ttyOut == nil {
		return BackgroundDark
	}

	if bg, ok := queryOSC11Background(in, ttyOut, osc11Timeout); ok {
		return bg
	}
	return BackgroundDark
}

// parseColorFGBG parses the COLORFGBG environment variable (e.g. "15;0" or "0;default;15").
// Per xterm/rxvt convention, the last integer is the background ANSI color index:
// 0-6 and 8 are dark; 7 and 9-15 are light.
func parseColorFGBG(val string) (Background, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return BackgroundDark, false
	}
	parts := strings.Split(val, ";")
	bgStr := strings.TrimSpace(parts[len(parts)-1])
	idx, err := strconv.Atoi(bgStr)
	if err != nil || idx < 0 {
		return BackgroundDark, false
	}
	if idx < 7 || idx == 8 {
		return BackgroundDark, true
	}
	return BackgroundLight, true
}

// parseOSC11Response extracts RGB from an xterm OSC 11 reply like:
//   "\x1b]11;rgb:ffff/ffff/ffff\x07" or "\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\"
// and classifies background brightness using relative luminance (threshold 0.5).
func parseOSC11Response(resp string) (Background, bool) {
	idx := strings.Index(resp, "rgb:")
	if idx < 0 {
		return BackgroundDark, false
	}
	rest := resp[idx+4:]
	// Trim terminator BEL (\x07) or ST (\x1b\\)
	if end := strings.IndexAny(rest, "\x07\x1b"); end >= 0 {
		rest = rest[:end]
	}
	channels := strings.Split(rest, "/")
	if len(channels) != 3 {
		return BackgroundDark, false
	}
	r, okR := parseHexChannel(channels[0])
	g, okG := parseHexChannel(channels[1])
	b, okB := parseHexChannel(channels[2])
	if !okR || !okG || !okB {
		return BackgroundDark, false
	}

	luminance := 0.2126*r + 0.7152*g + 0.0722*b
	if luminance >= 0.5 {
		return BackgroundLight, true
	}
	return BackgroundDark, true
}

// parseHexChannel normalizes a 1-to-4 hex digit channel component to [0.0, 1.0].
func parseHexChannel(h string) (float64, bool) {
	h = strings.TrimSpace(h)
	if len(h) == 0 || len(h) > 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return 0, false
	}
	maxVal := float64((uint64(1) << (4 * len(h))) - 1)
	return float64(v) / maxVal, true
}
