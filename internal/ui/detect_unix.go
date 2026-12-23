//go:build unix

package ui

import (
	"bytes"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// queryOSC11Background queries the terminal's background color using xterm OSC 11
// with a strict poll timeout so startup never blocks on non-responding terminals.
func queryOSC11Background(in, out *os.File, timeout time.Duration) (Background, bool) {
	fd := int(in.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return BackgroundDark, false
	}
	defer func() {
		_ = term.Restore(fd, oldState)
	}()

	// Send OSC 11 query: ESC ] 11 ; ? BEL
	if _, err := out.Write([]byte("\x1b]11;?\x07")); err != nil {
		return BackgroundDark, false
	}

	var buf bytes.Buffer
	tmp := make([]byte, 64)
	deadline := time.Now().Add(timeout)

	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		ms := int(rem.Milliseconds())
		if ms < 1 {
			ms = 1
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if err != nil || n <= 0 {
			break
		}
		if (fds[0].Revents & unix.POLLIN) == 0 {
			break
		}
		nr, err := unix.Read(fd, tmp)
		if err != nil || nr <= 0 {
			break
		}
		buf.Write(tmp[:nr])
		s := buf.String()
		if bytes.Contains(buf.Bytes(), []byte{'\x07'}) || bytes.Contains(buf.Bytes(), []byte("\x1b\\")) {
			return parseOSC11Response(s)
		}
		if buf.Len() >= 64 {
			break
		}
	}

	if buf.Len() > 0 {
		return parseOSC11Response(buf.String())
	}
	return BackgroundDark, false
}
