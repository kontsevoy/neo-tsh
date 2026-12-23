package ui

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// KV represents a single key-value row in a card.
type KV struct {
	Key   string
	Value string
}

// RenderBox renders a sleek rounded (UTF-8) or ASCII card with an optional title.
func (r *Renderer) RenderBox(w io.Writer, title string, titleColor func(string) string, borderColor func(string) string, lines []string) {
	if borderColor == nil {
		borderColor = r.Border
	}
	if titleColor == nil {
		titleColor = r.Bold
	}

	tl, tr, bl, br, h, v := "╭", "╮", "╰", "╯", "─", "│"
	if !r.UTF8 {
		tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
	}

	innerWidth := r.Width - 4 // "│ " + content + " │"
	if innerWidth < 40 {
		innerWidth = 40
	}

	// Expand width only if a line exceeds innerWidth slightly? No: keep crisp box width,
	// or auto-size to max line width within bounds so short cards look tailored!
	contentMax := VisibleWidth(title) + 4
	for _, l := range lines {
		if vw := VisibleWidth(l); vw > contentMax {
			contentMax = vw
		}
	}
	if contentMax < 48 {
		contentMax = 48
	}
	if contentMax < innerWidth {
		innerWidth = contentMax
	}

	// Top border
	if title == "" {
		fmt.Fprintf(w, "%s\n", borderColor(tl+strings.Repeat(h, innerWidth+2)+tr))
	} else {
		styledTitle := titleColor(title)
		titleVis := VisibleWidth(title)
		rem := innerWidth - titleVis - 1
		if rem < 1 {
			rem = 1
		}
		fmt.Fprintf(w, "%s %s %s\n",
			borderColor(tl+h),
			styledTitle,
			borderColor(strings.Repeat(h, rem)+tr),
		)
	}

	// Body lines — wrap any overflowing lines cleanly so the right border is always razor-straight.
	for _, line := range lines {
		vis := VisibleWidth(line)
		if vis <= innerWidth {
			pad := strings.Repeat(" ", innerWidth-vis)
			fmt.Fprintf(w, "%s %s%s %s\n", borderColor(v), line, pad, borderColor(v))
			continue
		}
		// Wrap plain-ish overflow lines cleanly without breaking ANSI reset.
		for _, chunk := range splitToWidth(line, innerWidth) {
			cv := VisibleWidth(chunk)
			pad := ""
			if cv < innerWidth {
				pad = strings.Repeat(" ", innerWidth-cv)
			}
			fmt.Fprintf(w, "%s %s%s %s\n", borderColor(v), chunk, pad, borderColor(v))
		}
	}

	// Bottom border
	fmt.Fprintf(w, "%s\n", borderColor(bl+strings.Repeat(h, innerWidth+2)+br))
}

// splitToWidth splits a possibly-ANSI-styled string into lines of at most maxW visible columns.
func splitToWidth(s string, maxW int) []string {
	if maxW < 8 || VisibleWidth(s) <= maxW {
		return []string{s}
	}
	var out []string
	var cur strings.Builder
	var activeANSI strings.Builder
	vis := 0
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			end := i + 2
			for end < len(s) && !((s[end] >= 'a' && s[end] <= 'z') || (s[end] >= 'A' && s[end] <= 'Z')) {
				end++
			}
			if end < len(s) {
				seq := s[i : end+1]
				cur.WriteString(seq)
				if seq == "\x1b[0m" {
					activeANSI.Reset()
				} else {
					activeANSI.WriteString(seq)
				}
				i = end + 1
				continue
			}
		}
		r, size := decodeRuneAt(s, i)
		if vis+1 > maxW {
			if activeANSI.Len() > 0 {
				cur.WriteString("\x1b[0m")
			}
			out = append(out, cur.String())
			cur.Reset()
			if activeANSI.Len() > 0 {
				cur.WriteString(activeANSI.String())
			}
			vis = 0
		}
		cur.WriteRune(r)
		vis++
		i += size
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func decodeRuneAt(s string, i int) (rune, int) {
	for _, r := range s[i:] {
		return r, len(string(r))
	}
	return 0, 1
}

// RenderKVLines aligns key-value rows cleanly for display inside a card,
// wrapping long values neatly under the value column.
func (r *Renderer) RenderKVLines(rows []KV) []string {
	keyWidth := 0
	for _, row := range rows {
		if row.Key == "" {
			continue
		}
		if n := len(row.Key); n > keyWidth {
			keyWidth = n
		}
	}
	if keyWidth < 12 {
		keyWidth = 12
	}

	innerWidth := r.Width - 4
	if innerWidth < 40 {
		innerWidth = 40
	}
	valWidth := innerWidth - keyWidth - 2
	if valWidth < 24 {
		valWidth = 24
	}
	indent := strings.Repeat(" ", keyWidth+2)

	lines := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Key == "" && row.Value == "" {
			lines = append(lines, "")
			continue
		}
		if row.Key == "" {
			lines = append(lines, row.Value)
			continue
		}
		label := r.Dim(PadRight(row.Key, keyWidth))
		if VisibleWidth(row.Value) <= valWidth {
			lines = append(lines, fmt.Sprintf("%s  %s", label, row.Value))
			continue
		}
		chunks := splitToWidth(row.Value, valWidth)
		for i, ch := range chunks {
			if i == 0 {
				lines = append(lines, fmt.Sprintf("%s  %s", label, ch))
			} else {
				lines = append(lines, indent+ch)
			}
		}
	}
	return lines
}

// StepOK prints a completed progress step line to stderr.
func (r *Renderer) StepOK(title, detail string) {
	if detail != "" {
		fmt.Fprintf(r.Err, "  %s %s  %s\n", r.GreenBold(r.GlyphOK()), r.Bold(title), r.Dim(detail))
	} else {
		fmt.Fprintf(r.Err, "  %s %s\n", r.GreenBold(r.GlyphOK()), r.Bold(title))
	}
}

// StepWarn prints a warning step line to stderr.
func (r *Renderer) StepWarn(title, detail string) {
	if detail != "" {
		fmt.Fprintf(r.Err, "  %s %s  %s\n", r.YellowBold(r.GlyphWarn()), r.Yellow(title), r.Dim(detail))
	} else {
		fmt.Fprintf(r.Err, "  %s %s\n", r.YellowBold(r.GlyphWarn()), r.Yellow(title))
	}
}

// StepInfo prints an informational step line to stderr.
func (r *Renderer) StepInfo(title, detail string) {
	if detail != "" {
		fmt.Fprintf(r.Err, "  %s %s  %s\n", r.Cyan(r.GlyphArrow()), title, r.Dim(detail))
	} else {
		fmt.Fprintf(r.Err, "  %s %s\n", r.Cyan(r.GlyphArrow()), title)
	}
}

// RenderError prints a clean, structured error callout with an optional actionable hint.
func (r *Renderer) RenderError(title, message, hint string) {
	var lines []string
	maxLine := r.Width - 8
	if maxLine < 44 {
		maxLine = 44
	}
	for _, l := range WrapText(message, maxLine) {
		lines = append(lines, l)
	}
	if hint != "" {
		lines = append(lines, "")
		wrapped := WrapText(hint, maxLine-6)
		for i, l := range wrapped {
			if i == 0 {
				lines = append(lines, r.TipBold("Hint:")+" "+r.Dim(l))
			} else {
				lines = append(lines, "      "+r.Dim(l))
			}
		}
	}
	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, r.GlyphErr()+" "+title, r.ErrorBold, r.Error, lines)
}

// Spinner animates a Braille progress indicator on TTY stderr, degrading cleanly on non-TTY.
type Spinner struct {
	r      *Renderer
	label  string
	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once
}

var brailleFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// StartSpinner starts a progress spinner on stderr.
func (r *Renderer) StartSpinner(label string) *Spinner {
	s := &Spinner{
		r:      r,
		label:  label,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}

	if !r.IsTTYErr || !r.UTF8 {
		close(s.doneCh)
		return s
	}

	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		idx := 0
		render := func() {
			frame := r.Accent(brailleFrames[idx%len(brailleFrames)])
			fmt.Fprintf(r.Err, "\r\x1b[2K  %s %s", frame, r.Dim(s.label))
			idx++
		}
		render()
		for {
			select {
			case <-s.stopCh:
				fmt.Fprint(r.Err, "\r\x1b[2K")
				return
			case <-ticker.C:
				render()
			}
		}
	}()
	return s
}

// Stop stops the spinner and clears its line.
func (s *Spinner) Stop() {
	s.once.Do(func() {
		close(s.stopCh)
		<-s.doneCh
	})
}

// Succeed stops the spinner and prints a green completion step.
func (s *Spinner) Succeed(title, detail string) {
	s.Stop()
	s.r.StepOK(title, detail)
}

// Fail stops the spinner and prints a red failure step.
func (s *Spinner) Fail(title, detail string) {
	s.Stop()
	if detail != "" {
		fmt.Fprintf(s.r.Err, "  %s %s  %s\n", s.r.RedBold(s.r.GlyphErr()), s.r.Red(title), s.r.Dim(detail))
	} else {
		fmt.Fprintf(s.r.Err, "  %s %s\n", s.r.RedBold(s.r.GlyphErr()), s.r.Red(title))
	}
}
