//go:build !unix

package sshclient

import (
	"context"
	"os"

	"golang.org/x/crypto/ssh"
)

func watchWindowResize(_ context.Context, _ *os.File, _ *ssh.Session) func() {
	return func() {}
}
