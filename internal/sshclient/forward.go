package sshclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// PortForwardSpec represents a parsed -L [bind_addr:]local_port:target_host:target_port spec.
type PortForwardSpec struct {
	Raw        string
	BindAddr   string
	LocalPort  int
	TargetHost string
	TargetPort int
}

// ListenAddr returns host:port for the local TCP listener.
func (s PortForwardSpec) ListenAddr() string {
	return net.JoinHostPort(s.BindAddr, strconv.Itoa(s.LocalPort))
}

// TargetAddr returns host:port for the remote direct-tcpip dial.
func (s PortForwardSpec) TargetAddr() string {
	return net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))
}

// IsLoopback returns true if BindAddr is loopback (127.0.0.1, ::1, or localhost).
func (s PortForwardSpec) IsLoopback() bool {
	if strings.EqualFold(s.BindAddr, "localhost") {
		return true
	}
	ip := net.ParseIP(s.BindAddr)
	return ip != nil && ip.IsLoopback()
}

// ParsePortForward parses an OpenSSH/tsh -L specification:
//   - "8080:127.0.0.1:80" -> bind 127.0.0.1:8080 -> 127.0.0.1:80
//   - "127.0.0.1:8080:db.internal:5432" -> bind 127.0.0.1:8080 -> db.internal:5432
//   - "[::1]:8080:[::1]:80" -> bind [::1]:8080 -> [::1]:80
func ParsePortForward(raw string) (PortForwardSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PortForwardSpec{}, fmt.Errorf("empty port-forward specification")
	}

	parts, err := splitForwardFields(s)
	if err != nil {
		return PortForwardSpec{}, fmt.Errorf("invalid -L forward %q: %w", raw, err)
	}

	var bindAddr, localPortStr, targetHost, targetPortStr string
	switch len(parts) {
	case 3:
		bindAddr = "127.0.0.1"
		localPortStr, targetHost, targetPortStr = parts[0], parts[1], parts[2]
	case 4:
		bindAddr, localPortStr, targetHost, targetPortStr = parts[0], parts[1], parts[2], parts[3]
		if bindAddr == "" {
			bindAddr = "127.0.0.1"
		}
	default:
		return PortForwardSpec{}, fmt.Errorf("invalid -L forward %q (expected [bind_addr:]local_port:target_host:target_port)", raw)
	}

	localPort, err := strconv.Atoi(localPortStr)
	if err != nil || localPort < 0 || localPort > 65535 {
		return PortForwardSpec{}, fmt.Errorf("invalid local port %q in %q", localPortStr, raw)
	}
	targetPort, err := strconv.Atoi(targetPortStr)
	if err != nil || targetPort < 1 || targetPort > 65535 {
		return PortForwardSpec{}, fmt.Errorf("invalid target port %q in %q", targetPortStr, raw)
	}
	if targetHost == "" {
		return PortForwardSpec{}, fmt.Errorf("missing target host in %q", raw)
	}

	spec := PortForwardSpec{
		Raw:        raw,
		BindAddr:   bindAddr,
		LocalPort:  localPort,
		TargetHost: targetHost,
		TargetPort: targetPort,
	}
	// Spec 02-capabilities §2 & §3: bind loopback only.
	if !spec.IsLoopback() {
		return PortForwardSpec{}, fmt.Errorf("refusing non-loopback bind address %q in -L %q (bind 127.0.0.1, ::1, or localhost)", bindAddr, raw)
	}
	return spec, nil
}

// splitForwardFields splits colon-separated fields while respecting bracketed IPv6 like [::1].
func splitForwardFields(s string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBracket := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '[':
			if inBracket {
				return nil, fmt.Errorf("nested '['")
			}
			inBracket = true
		case ']':
			if !inBracket {
				return nil, fmt.Errorf("unexpected ']'")
			}
			inBracket = false
		case ':':
			if !inBracket {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if inBracket {
		return nil, fmt.Errorf("unclosed '['")
	}
	parts = append(parts, cur.String())
	return parts, nil
}

func startLocalForward(ctx context.Context, client *ssh.Client, spec PortForwardSpec, debugf func(string, ...any)) (string, error) {
	ln, err := net.Listen("tcp", spec.ListenAddr())
	if err != nil {
		return "", fmt.Errorf("bind local forward %s: %w", spec.ListenAddr(), err)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		target := spec.TargetAddr()
		for {
			localConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(lc net.Conn) {
				defer lc.Close()
				remoteConn, err := client.Dial("tcp", target)
				if err != nil {
					if debugf != nil {
						debugf("direct-tcpip dial %s failed: %v", target, err)
					}
					return
				}
				defer remoteConn.Close()

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(remoteConn, lc)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(lc, remoteConn)
					done <- struct{}{}
				}()
				<-done
			}(localConn)
		}
	}()

	return ln.Addr().String(), nil
}
