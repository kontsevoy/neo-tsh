package ui

import (
	"fmt"
	"io"
	"strings"
)

// TableColumn defines one column in a structured terminal table.
type TableColumn struct {
	Title    string
	MinWidth int
	MaxWidth int // 0 = auto / flexible
	Flex     bool
}

// RenderTable renders a clean, modern, ANSI-aware table with rounded UTF-8 borders
// (or crisp ASCII fallback), hairline header separator, and multi-line cell wrapping
// so long label lists stay razor-aligned inside any terminal width.
func (r *Renderer) RenderTable(w io.Writer, cols []TableColumn, rows [][][]string) {
	if len(cols) == 0 {
		return
	}

	tl, tr, bl, br, h, v := "╭", "╮", "╰", "╯", "─", "│"
	ltee, rtee := "├", "┤"
	if !r.UTF8 {
		tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
		ltee, rtee = "+", "+"
	}

	// Measure natural widths of each column from headers + cell lines.
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = VisibleWidth(c.Title)
		if c.MinWidth > widths[i] {
			widths[i] = c.MinWidth
		}
	}
	for _, row := range rows {
		for i := 0; i < len(cols) && i < len(row); i++ {
			for _, line := range row[i] {
				if vw := VisibleWidth(line); vw > widths[i] {
					widths[i] = vw
				}
			}
		}
	}

	// Cap fixed columns with MaxWidth.
	for i, c := range cols {
		if c.MaxWidth > 0 && widths[i] > c.MaxWidth {
			widths[i] = c.MaxWidth
		}
	}

	// Fit total width cleanly to terminal width by adjusting Flex columns first.
	// Inner horizontal space = r.Width - 4 ("│ " + content + " │"), with 2-space gaps between columns.
	maxInner := r.Width - 4
	if maxInner < 48 {
		maxInner = 48
	}
	gapTotal := (len(cols) - 1) * 2
	sumWidths := func() int {
		s := gapTotal
		for _, cw := range widths {
			s += cw
		}
		return s
	}

	if total := sumWidths(); total > maxInner {
		excess := total - maxInner
		// Shrink flex columns first down to their MinWidth (or 16).
		for i, c := range cols {
			if !c.Flex || excess <= 0 {
				continue
			}
			floor := c.MinWidth
			if floor < 16 {
				floor = 16
			}
			if widths[i] > floor {
				cut := widths[i] - floor
				if cut > excess {
					cut = excess
				}
				widths[i] -= cut
				excess -= cut
			}
		}
		// If still slightly wider, trim widest non-flex columns gently down to MinWidth.
		for i, c := range cols {
			if excess <= 0 {
				break
			}
			floor := c.MinWidth
			if floor < 10 {
				floor = 10
			}
			if widths[i] > floor {
				cut := widths[i] - floor
				if cut > excess {
					cut = excess
				}
				widths[i] -= cut
				excess -= cut
			}
		}
	} else if total < maxInner {
		// Expand flex column modestly (up to maxInner) so box looks balanced without feeling sparse.
		// Keep short tables tidy rather than stretching across an empty expanse.
		targetInner := total
		if targetInner < 54 && maxInner >= 54 {
			targetInner = 54
		}
		if extra := targetInner - total; extra > 0 {
			for i, c := range cols {
				if c.Flex {
					widths[i] += extra
					break
				}
			}
		}
	}

	innerWidth := sumWidths()

	// Top border
	fmt.Fprintf(w, "%s\n", r.Border(tl+strings.Repeat(h, innerWidth+2)+tr))

	// Header row
	var hdrParts []string
	for i, c := range cols {
		hdrParts = append(hdrParts, r.Dim(PadRight(strings.ToUpper(c.Title), widths[i])))
	}
	fmt.Fprintf(w, "%s %s %s\n", r.Border(v), strings.Join(hdrParts, "  "), r.Border(v))

	// Hairline divider under header
	fmt.Fprintf(w, "%s\n", r.Border(ltee+strings.Repeat(h, innerWidth+2)+rtee))

	// Data rows (supporting multi-line cells cleanly)
	for _, row := range rows {
		// Wrap any cell line that exceeds its column width.
		wrappedCells := make([][]string, len(cols))
		maxLines := 1
		for i := range cols {
			var cellLines []string
			if i < len(row) {
				for _, line := range row[i] {
					if VisibleWidth(line) <= widths[i] {
						cellLines = append(cellLines, line)
					} else {
						cellLines = append(cellLines, splitToWidth(line, widths[i])...)
					}
				}
			}
			if len(cellLines) == 0 {
				cellLines = []string{""}
			}
			wrappedCells[i] = cellLines
			if len(cellLines) > maxLines {
				maxLines = len(cellLines)
			}
		}

		for lineIdx := 0; lineIdx < maxLines; lineIdx++ {
			var parts []string
			for colIdx := range cols {
				val := ""
				if lineIdx < len(wrappedCells[colIdx]) {
					val = wrappedCells[colIdx][lineIdx]
				}
				parts = append(parts, PadRight(val, widths[colIdx]))
			}
			fmt.Fprintf(w, "%s %s %s\n", r.Border(v), strings.Join(parts, "  "), r.Border(v))
		}
	}

	// Bottom border
	fmt.Fprintf(w, "%s\n", r.Border(bl+strings.Repeat(h, innerWidth+2)+br))
}
