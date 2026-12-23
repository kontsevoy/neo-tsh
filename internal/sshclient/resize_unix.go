//go:build unix

package sshclient

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func watchWindowResize(ctx context.Context, stdin *os.File, sess *ssh.Session) func() {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGWINCH)

	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				if w, h, err := term.GetSize(int(stdin.Fd())); err == nil && w > 0 && h > 0 {
					_ = sess.WindowChange(h, w)
				}
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	return func() {
		signal.Stop(ch)
		close(done)
	}
}
