package cli

import (
	"crypto/tls"
	"fmt"
	"strings"

	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

func parseTLSKeyPair(certPEM, keyPEM []byte) (tls.Certificate, error) {
	return tls.X509KeyPair(certPEM, keyPEM)
}

func runLogout(opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}

	st, err := store.Open("")
	if err != nil {
		return err
	}

	var proxyHost string
	if strings.TrimSpace(opts.Proxy) != "" {
		parsed, err := protocol.ParseProxyAddress(opts.Proxy)
		if err != nil {
			return err
		}
		proxyHost = parsed.Host
	}

	res, err := st.Logout(proxyHost, strings.TrimSpace(opts.User))
	if err != nil {
		return err
	}

	fmt.Fprintln(r.Out)
	if len(res.Removed) == 0 {
		msg := "No active Teleport sessions found."
		if proxyHost != "" {
			msg = fmt.Sprintf("No active session found for proxy %q.", proxyHost)
		}
		r.RenderBox(r.Out, "Already logged out", r.Dim, r.Border, []string{
			r.Dim(msg),
			r.Dim("Store: " + st.HomeDir),
		})
		fmt.Fprintln(r.Out)
		return nil
	}

	var rows []ui.KV
	for _, rm := range res.Removed {
		who := rm.Username
		if who == "" {
			who = "(all users)"
		}
		target := rm.ProxyAddr
		if rm.Cluster != "" {
			target = fmt.Sprintf("%s %s %s", r.Bold(rm.Cluster), r.Dim(r.GlyphDot()), r.Cyan(rm.ProxyAddr))
		} else {
			target = r.Cyan(rm.ProxyAddr)
		}
		rows = append(rows, ui.KV{
			Key:   "Cleared",
			Value: fmt.Sprintf("%s  %s", r.Bold(who), target),
		})
	}

	rows = append(rows, ui.KV{Key: "Credentials", Value: r.Dim("private keys, X.509 & SSH certs, trusted CAs removed")})
	if res.RemovedAgentKeys > 0 {
		rows = append(rows, ui.KV{
			Key:   "SSH Agent",
			Value: r.Green(fmt.Sprintf("%d key(s) removed from ssh-agent", res.RemovedAgentKeys)),
		})
	}
	if len(res.RemainingProfiles) > 0 {
		rows = append(rows, ui.KV{
			Key:   "Remaining",
			Value: r.Cyan(strings.Join(res.RemainingProfiles, ", ")),
		})
	}
	rows = append(rows, ui.KV{Key: "Store", Value: r.Dim(st.HomeDir)})

	title := fmt.Sprintf("%s Logged out (%d profile%s)", r.GlyphOK(), len(res.Removed), pluralS(len(res.Removed)))
	r.RenderBox(r.Out, title, r.GreenBold, r.Border, r.RenderKVLines(rows))
	fmt.Fprintln(r.Out)
	return nil
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
