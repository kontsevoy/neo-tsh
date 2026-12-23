package ui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// PromptPassword prompts for a password without echoing characters on TTY.
// Includes "Enter password" phrasing for clarity and automation compatibility.
func (r *Renderer) PromptPassword(user, cluster string) (string, error) {
	target := user
	if cluster != "" {
		target = fmt.Sprintf("%s@%s", user, cluster)
	}
	fmt.Fprintf(r.Err, "  %s Enter password for %s: ", r.Accent(r.GlyphArrow()), r.Bold(target))

	if r.In != nil && term.IsTerminal(int(r.In.Fd())) {
		raw, err := term.ReadPassword(int(r.In.Fd()))
		fmt.Fprintln(r.Err)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(raw), nil
	}

	line, err := readLine(r.In)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return line, nil
}

// PromptOTP prompts for a 6-digit TOTP code.
// Includes "OTP" phrasing for clarity and automation compatibility.
func (r *Renderer) PromptOTP() (string, error) {
	fmt.Fprintf(r.Err, "  %s Enter an OTP code from a device: ", r.Accent(r.GlyphArrow()))
	line, err := readLine(r.In)
	if err != nil {
		return "", fmt.Errorf("read OTP code: %w", err)
	}
	return strings.ReplaceAll(strings.TrimSpace(line), " ", ""), nil
}

// PromptPIN prompts for a FIDO2 security key PIN without echoing characters on TTY.
func (r *Renderer) PromptPIN(deviceName string, retries int) (string, error) {
	hint := ""
	if retries > 0 {
		label := fmt.Sprintf("(%d attempt%s left)", retries, func() string {
			if retries == 1 {
				return ""
			}
			return "s"
		}())
		if retries <= 2 {
			hint = " " + r.Yellow(label)
		} else {
			hint = " " + r.Dim(label)
		}
	}
	dev := deviceName
	if dev == "" {
		dev = "security key"
	}
	fmt.Fprintf(r.Err, "  %s Enter PIN for %s%s: ", r.Accent(r.GlyphArrow()), r.Bold(dev), hint)

	if r.In != nil && term.IsTerminal(int(r.In.Fd())) {
		raw, err := term.ReadPassword(int(r.In.Fd()))
		fmt.Fprintln(r.Err)
		if err != nil {
			return "", fmt.Errorf("read security key PIN: %w", err)
		}
		return string(raw), nil
	}

	line, err := readLine(r.In)
	if err != nil {
		return "", fmt.Errorf("read security key PIN: %w", err)
	}
	return line, nil
}

// AccountChoice represents one discoverable passkey credential on a security key.
type AccountChoice struct {
	Name        string
	DisplayName string
}

// PromptAccountSelect displays a clean numbered list when a security key has multiple
// discoverable Teleport accounts during passwordless login.
func (r *Renderer) PromptAccountSelect(accounts []AccountChoice) (int, error) {
	var lines []string
	lines = append(lines, r.Dim("Multiple passkeys found on security key — choose an account:"))
	lines = append(lines, "")
	for i, acc := range accounts {
		label := acc.Name
		if label == "" {
			label = acc.DisplayName
		} else if acc.DisplayName != "" && acc.DisplayName != acc.Name {
			label = fmt.Sprintf("%s  %s", r.Bold(acc.Name), r.Dim("("+acc.DisplayName+")"))
		} else {
			label = r.Bold(acc.Name)
		}
		lines = append(lines, fmt.Sprintf("  %s  %s", r.CyanBold(fmt.Sprintf("%d)", i+1)), label))
	}
	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, "Select Account", r.Accent, r.Border, lines)

	for {
		fmt.Fprintf(r.Err, "  %s Choose account [1-%d] %s: ", r.Accent(r.GlyphArrow()), len(accounts), r.Dim("[1]"))
		line, err := readLine(r.In)
		if err != nil {
			return 0, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			return 0, nil
		}
		var choice int
		if _, err := fmt.Sscanf(s, "%d", &choice); err == nil && choice >= 1 && choice <= len(accounts) {
			return choice - 1, nil
		}
		r.StepWarn("Invalid selection", fmt.Sprintf("enter a number between 1 and %d", len(accounts)))
	}
}

// PromptText prompts for a non-secret text value (e.g., proxy address or username).
func (r *Renderer) PromptText(label, defaultVal string) (string, error) {
	if defaultVal != "" {
		fmt.Fprintf(r.Err, "  %s %s %s: ", r.Accent(r.GlyphArrow()), label, r.Dim("["+defaultVal+"]"))
	} else {
		fmt.Fprintf(r.Err, "  %s %s: ", r.Accent(r.GlyphArrow()), label)
	}
	line, err := readLine(r.In)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return defaultVal, nil
	}
	return val, nil
}

func readLine(in *os.File) (string, error) {
	if in == nil {
		return "", io.EOF
	}
	// Read byte-by-byte so we never over-buffer subsequent prompts on the same fd (important for PTY/pipes).
	var buf []byte
	var b [1]byte
	for {
		n, err := in.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			if b[0] != '\r' {
				buf = append(buf, b[0])
			}
		}
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				break
			}
			return "", err
		}
	}
	return string(buf), nil
}

// ConsumeUnused ensures bufio import stays unused-free if removed later.
var _ = bufio.ErrAdvanceTooFar
