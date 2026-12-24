package ui

import (
	"fmt"
	"io"
	"strings"
)

// HelpDoc is a structured representation of a command help screen.
type HelpDoc struct {
	Brand       string
	Version     string
	Summary     string
	Usage       []string
	Commands    []HelpItem
	Args        []HelpItem
	FlagGroups  []HelpFlagGroup
	Notes       []string
	Examples    []HelpExample
	Footer      string
}

type HelpItem struct {
	Name        string
	Description string
}

type HelpFlagGroup struct {
	Title string
	Flags []HelpFlag
}

type HelpFlag struct {
	Short       string
	Long        string
	Negatable   bool
	ValueHint   string
	Default     string
	EnvVar      string
	Description string
	Unsupported bool
}

type HelpExample struct {
	Comment string
	Command string
}

// RenderHelp renders a refined, readable, grouped help screen tailored to terminal width.
func (r *Renderer) RenderHelp(w io.Writer, doc HelpDoc) {
	// 1. Header
	fmt.Fprintln(w)
	brandLine := fmt.Sprintf("%s %s", r.Accent(r.GlyphBrand()), r.Bold(doc.Brand))
	if doc.Version != "" {
		brandLine += "  " + r.Pill(doc.Version)
	}
	fmt.Fprintln(w, brandLine)
	if doc.Summary != "" {
		fmt.Fprintf(w, "  %s\n", r.Dim(doc.Summary))
	}

	// 2. Usage
	if len(doc.Usage) > 0 {
		r.sectionHeader(w, "USAGE")
		for _, u := range doc.Usage {
			fmt.Fprintf(w, "  %s\n", r.highlightUsage(u))
		}
	}

	// 3. Subcommands
	if len(doc.Commands) > 0 {
		r.sectionHeader(w, "COMMANDS")
		colW := 14
		for _, c := range doc.Commands {
			if len(c.Name)+2 > colW {
				colW = len(c.Name) + 2
			}
		}
		for _, c := range doc.Commands {
			fmt.Fprintf(w, "  %s  %s\n", r.CyanBold(PadRight(c.Name, colW)), c.Description)
		}
	}

	// 4. Positional arguments
	if len(doc.Args) > 0 {
		r.sectionHeader(w, "ARGUMENTS")
		colW := 16
		for _, a := range doc.Args {
			if len(a.Name)+2 > colW {
				colW = len(a.Name) + 2
			}
		}
		for _, a := range doc.Args {
			fmt.Fprintf(w, "  %s  %s\n", r.WarningBold(PadRight(a.Name, colW)), a.Description)
		}
	}

	// 5. Categorized flags
	if len(doc.FlagGroups) > 0 {
		// Compute unified left-column width across all groups for razor-sharp alignment.
		leftCol := 28
		for _, g := range doc.FlagGroups {
			for _, f := range g.Flags {
				sigW := len(flagPlainSignature(f))
				if sigW > leftCol && sigW <= 34 {
					leftCol = sigW
				}
			}
		}
		descWidth := r.Width - leftCol - 6
		if descWidth < 30 {
			descWidth = 30
		}

		for _, g := range doc.FlagGroups {
			r.sectionHeader(w, strings.ToUpper(g.Title))
			for _, f := range g.Flags {
				plainSig := flagPlainSignature(f)
				styledSig := r.flagStyledSignature(f)

				// Build metadata suffix pills
				var meta []string
				if f.Default != "" {
					meta = append(meta, r.Dim("default: "+f.Default))
				}
				if f.EnvVar != "" {
					meta = append(meta, r.Dim("$"+f.EnvVar))
				}
				if f.Unsupported {
					meta = append(meta, r.WarnPill("unsupported in v1"))
				}

				wrapped := WrapText(f.Description, descWidth)
				if len(wrapped) == 0 {
					wrapped = []string{""}
				}

				if len(plainSig) <= leftCol {
					pad := strings.Repeat(" ", leftCol-len(plainSig))
					firstLine := wrapped[0]
					if len(wrapped) == 1 && len(meta) > 0 {
						metaStr := strings.Join(meta, r.Dim(" · "))
						if VisibleWidth(firstLine)+2+VisibleWidth(metaStr) <= descWidth+10 {
							fmt.Fprintf(w, "  %s%s  %s  %s\n", styledSig, pad, firstLine, metaStr)
							continue
						}
					}
					fmt.Fprintf(w, "  %s%s  %s\n", styledSig, pad, firstLine)
					for _, cont := range wrapped[1:] {
						fmt.Fprintf(w, "  %s  %s\n", strings.Repeat(" ", leftCol), cont)
					}
					if len(meta) > 0 {
						fmt.Fprintf(w, "  %s  %s\n", strings.Repeat(" ", leftCol), strings.Join(meta, r.Dim(" · ")))
					}
				} else {
					// Long flag signature gets its own line so descriptions stay aligned.
					fmt.Fprintf(w, "  %s\n", styledSig)
					for _, cont := range wrapped {
						fmt.Fprintf(w, "  %s  %s\n", strings.Repeat(" ", leftCol), cont)
					}
					if len(meta) > 0 {
						fmt.Fprintf(w, "  %s  %s\n", strings.Repeat(" ", leftCol), strings.Join(meta, r.Dim(" · ")))
					}
				}
			}
		}
	}

	// 6. Notes
	if len(doc.Notes) > 0 {
		r.sectionHeader(w, "NOTES")
		for _, n := range doc.Notes {
			lines := WrapText(n, r.Width-6)
			for i, l := range lines {
				if i == 0 {
					fmt.Fprintf(w, "  %s %s\n", r.Dim(r.GlyphDot()), r.Dim(l))
				} else {
					fmt.Fprintf(w, "    %s\n", r.Dim(l))
				}
			}
		}
	}

	// 7. Examples
	if len(doc.Examples) > 0 {
		r.sectionHeader(w, "EXAMPLES")
		for i, ex := range doc.Examples {
			if i > 0 {
				fmt.Fprintln(w)
			}
			if ex.Comment != "" {
				fmt.Fprintf(w, "  %s\n", r.Dim("# "+ex.Comment))
			}
			fmt.Fprintf(w, "  %s %s\n", r.Accent("$"), r.highlightExample(ex.Command))
		}
	}

	if doc.Footer != "" {
		fmt.Fprintf(w, "\n  %s\n", r.Dim(doc.Footer))
	}
	fmt.Fprintln(w)
}

func (r *Renderer) sectionHeader(w io.Writer, title string) {
	lineChar := "─"
	if !r.UTF8 {
		lineChar = "-"
	}
	rem := r.Width - len(title) - 4
	if rem < 4 {
		rem = 4
	}
	fmt.Fprintf(w, "\n%s %s\n", r.Bold(title), r.Border(strings.Repeat(lineChar, rem)))
}

func flagPlainSignature(f HelpFlag) string {
	var b strings.Builder
	if f.Short != "" {
		b.WriteString("-" + f.Short + ", ")
	} else {
		b.WriteString("    ")
	}
	if f.Negatable {
		b.WriteString("--[no-]" + f.Long)
	} else {
		b.WriteString("--" + f.Long)
	}
	if f.ValueHint != "" {
		b.WriteString("=" + f.ValueHint)
	}
	return b.String()
}

func (r *Renderer) flagStyledSignature(f HelpFlag) string {
	var b strings.Builder
	if f.Short != "" {
		b.WriteString(r.Primary("-" + f.Short))
		b.WriteString(r.Dim(", "))
	} else {
		b.WriteString("    ")
	}
	if f.Negatable {
		b.WriteString(r.Primary("--"))
		b.WriteString(r.Dim("[no-]"))
		b.WriteString(r.Primary(f.Long))
	} else {
		b.WriteString(r.Primary("--" + f.Long))
	}
	if f.ValueHint != "" {
		b.WriteString(r.Comment("="))
		b.WriteString(r.Warning(f.ValueHint))
	}
	return b.String()
}

func (r *Renderer) highlightUsage(u string) string {
	parts := strings.Fields(u)
	for i, p := range parts {
		switch {
		case i == 0:
			parts[i] = r.Bold(p)
		case strings.HasPrefix(p, "<") || strings.HasPrefix(p, "[<"):
			parts[i] = r.Warning(p)
		case strings.HasPrefix(p, "["):
			parts[i] = r.Comment(p)
		default:
			parts[i] = r.TipBold(p)
		}
	}
	return strings.Join(parts, " ")
}

func (r *Renderer) highlightExample(cmd string) string {
	parts := strings.Fields(cmd)
	for i, p := range parts {
		switch {
		case i == 0:
			parts[i] = r.Bold(p)
		case strings.HasPrefix(p, "-"):
			if eq := strings.IndexByte(p, '='); eq > 0 {
				parts[i] = r.Cyan(p[:eq]) + r.Dim("=") + p[eq+1:]
			} else {
				parts[i] = r.Cyan(p)
			}
		case p == "login" || p == "logout" || p == "ssh" || p == "status" || p == "ls" || p == "headless":
			parts[i] = r.CyanBold(p)
		}
	}
	return strings.Join(parts, " ")
}
