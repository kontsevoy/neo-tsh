package store

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"neo-tsh/internal/protocol"
)

// ExportOptions configures -o/--out identity file generation.
type ExportOptions struct {
	OutPath     string
	Format      string // "file", "openssh", "kubernetes"
	Overwrite   bool
	Proxy       *protocol.ProxyAddress
	Cluster     string
	KubeCluster string
	Keys        *protocol.KeyPair
	TLSCertPEM  []byte
	SSHCertRaw  []byte
	HostSigners []protocol.HostSigner
}

// ExportIdentity writes an identity file in Teleport ("file"), OpenSSH ("openssh"),
// or kubeconfig ("kubernetes") format (spec 00 §4, 01 §6.3, 02 §4).
func ExportIdentity(opts ExportOptions) ([]string, error) {
	if opts.OutPath == "" {
		return nil, fmt.Errorf("output path is required")
	}

	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "file"
	}

	if !opts.Overwrite {
		if _, err := os.Stat(opts.OutPath); err == nil {
			return nil, fmt.Errorf("output file %q already exists (use --overwrite to replace)", opts.OutPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), dirPerms); err != nil {
		return nil, err
	}

	switch format {
	case "file":
		var buf bytes.Buffer
		if len(opts.Keys.SSHPrivateKeyPEM) > 0 {
			buf.Write(ensureTrailingNewline(opts.Keys.SSHPrivateKeyPEM))
		}
		if len(opts.SSHCertRaw) > 0 {
			buf.Write(ensureTrailingNewline(opts.SSHCertRaw))
		}
		if len(opts.Keys.TLSPrivateKeyPEM) > 0 {
			buf.Write(ensureTrailingNewline(opts.Keys.TLSPrivateKeyPEM))
		}
		if len(opts.TLSCertPEM) > 0 {
			buf.Write(ensureTrailingNewline(opts.TLSCertPEM))
		}
		for _, hs := range opts.HostSigners {
			for _, ca := range hs.TLSCerts {
				buf.Write(ensureTrailingNewline(ca))
			}
			for _, chk := range hs.CheckingKeys {
				keyStr := strings.TrimSpace(string(chk))
				if keyStr != "" {
					hosts := buildKnownHostPatterns(opts.Proxy.Host, hs.DomainName)
					fmt.Fprintf(&buf, "@cert-authority %s %s type=host\n", hosts, keyStr)
				}
			}
		}
		if err := writeFileAtomic(opts.OutPath, buf.Bytes(), keyFilePerms); err != nil {
			return nil, err
		}
		return []string{opts.OutPath}, nil

	case "openssh":
		certPath := opts.OutPath + "-cert.pub"
		pubPath := opts.OutPath + ".pub"
		if !opts.Overwrite {
			for _, p := range []string{certPath, pubPath} {
				if _, err := os.Stat(p); err == nil {
					return nil, fmt.Errorf("output file %q already exists (use --overwrite to replace)", p)
				}
			}
		}
		if err := writeFileAtomic(opts.OutPath, ensureTrailingNewline(opts.Keys.SSHPrivateKeyPEM), keyFilePerms); err != nil {
			return nil, err
		}
		written := []string{opts.OutPath}
		if len(opts.SSHCertRaw) > 0 {
			if err := writeFileAtomic(certPath, ensureTrailingNewline(opts.SSHCertRaw), pubFilePerms); err != nil {
				return nil, err
			}
			written = append(written, certPath)
		}
		if len(opts.Keys.SSHPublicKeyAuth) > 0 {
			if err := writeFileAtomic(pubPath, ensureTrailingNewline(opts.Keys.SSHPublicKeyAuth), pubFilePerms); err != nil {
				return nil, err
			}
			written = append(written, pubPath)
		}
		return written, nil

	case "kubernetes":
		var caBuf bytes.Buffer
		for _, hs := range opts.HostSigners {
			for _, ca := range hs.TLSCerts {
				caBuf.Write(ensureTrailingNewline(ca))
			}
		}
		if caBuf.Len() == 0 {
			return nil, fmt.Errorf("no cluster CA certificates available for kubeconfig")
		}
		sni := kubeTLSServerName(opts.Proxy.Host)
		ctxName := opts.Cluster
		if opts.KubeCluster != "" {
			ctxName = opts.Cluster + "-" + opts.KubeCluster
		}
		kubeYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %s
clusters:
- name: %s
  cluster:
    server: https://%s
    tls-server-name: %s
    certificate-authority-data: %s
contexts:
- name: %s
  context:
    cluster: %s
    user: %s
users:
- name: %s
  user:
    client-certificate-data: %s
    client-key-data: %s
`,
			ctxName,
			ctxName,
			opts.Proxy.WebAddr,
			sni,
			base64.StdEncoding.EncodeToString(caBuf.Bytes()),
			ctxName,
			ctxName,
			ctxName,
			ctxName,
			base64.StdEncoding.EncodeToString(opts.TLSCertPEM),
			base64.StdEncoding.EncodeToString(opts.Keys.TLSPrivateKeyPEM),
		)
		if err := writeFileAtomic(opts.OutPath, []byte(kubeYAML), keyFilePerms); err != nil {
			return nil, err
		}
		return []string{opts.OutPath}, nil

	default:
		return nil, fmt.Errorf("unsupported identity format %q (expected file, openssh, or kubernetes)", opts.Format)
	}
}

// kubeTLSServerName computes kube-teleport-proxy-alpn.<proxyHost> or
// kube-teleport-proxy-alpn.teleport.cluster.local when host is an IP/empty (spec §2.2, §6.3).
func kubeTLSServerName(proxyHost string) string {
	const prefix = "kube-teleport-proxy-alpn."
	if proxyHost == "" || net.ParseIP(proxyHost) != nil {
		return prefix + "teleport.cluster.local"
	}
	return prefix + proxyHost
}
