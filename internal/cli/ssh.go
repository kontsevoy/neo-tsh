package cli

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"neo-tsh/internal/fido2"
	"neo-tsh/internal/protocol"
	"neo-tsh/internal/sshclient"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

// RemoteExitError propagates a remote SSH command's non-zero exit status cleanly
// without printing an extra CLI error box.
type RemoteExitError struct {
	Code int
}

func (e *RemoteExitError) Error() string {
	return fmt.Sprintf("remote command exited with status %d", e.Code)
}

func runSSH(ctx context.Context, opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}
	if err := applyMLock(opts.MLock, r); err != nil {
		return err
	}

	if opts.SSHTarget == "" {
		return fmt.Errorf("missing target host (usage: neo-tsh ssh [<flags>] <[user@]host> [<command>...])")
	}

	// Parse [login@]host
	targetLogin, targetHost := parseSSHTarget(opts.SSHTarget)
	if targetLogin == "" {
		targetLogin = strings.TrimSpace(opts.Login)
	}

	// Parse all -L port-forward specifications upfront (fails closed on non-loopback).
	forwards := make([]sshclient.PortForwardSpec, 0, len(opts.Forwards))
	for _, raw := range opts.Forwards {
		spec, err := sshclient.ParsePortForward(raw)
		if err != nil {
			return err
		}
		forwards = append(forwards, spec)
	}

	debugf := func(format string, args ...any) {
		if opts.Debug {
			fmt.Fprintf(r.Err, "  %s %s\n", r.Dim("[debug]"), r.Dim(fmt.Sprintf(format, args...)))
		}
	}

	var (
		proxyAddr     *protocol.ProxyAddress
		rootCluster   string
		targetCluster string
		clientCert    tls.Certificate
		hostCAPEMs    [][]byte
		sshHostCAs    []ssh.PublicKey
		sshPrivKey    crypto.Signer
		sshCert       *ssh.Certificate
		sshPubAuth    []byte
		username      string
		dialTimeout   = 30 * time.Second
		isHeadless    = opts.Headless || strings.EqualFold(opts.Auth, "headless")
	)

	if isHeadless {
		// Stateless in-memory headless login (1-minute MFA-verified cert, zero disk writes).
		hc, cleanup, err := authenticateHeadlessForSSH(ctx, opts, r, debugf)
		if err != nil {
			return err
		}
		defer cleanup()

		proxyAddr = hc.proxyAddr
		rootCluster = hc.rootCluster
		targetCluster = hc.targetCluster
		clientCert = hc.clientCert
		hostCAPEMs = hc.hostCAPEMs
		sshHostCAs = hc.sshHostCAs
		sshPrivKey = hc.keys.SSHPrivateKey
		sshCert = hc.validated.SSH.Cert
		sshPubAuth = hc.keys.SSHPublicKeyAuth
		username = hc.validated.Username
		if targetLogin == "" {
			if vis := protocol.VisiblePrincipals(hc.validated.SSH.ValidPrincipals); len(vis) > 0 {
				targetLogin = vis[0]
			}
		}
	} else {
		st, err := store.Open("")
		if err != nil {
			return err
		}
		var proxyHost string
		if strings.TrimSpace(opts.Proxy) != "" {
			p, err := protocol.ParseProxyAddress(opts.Proxy)
			if err != nil {
				return err
			}
			proxyHost = p.Host
		}
		sess, err := st.LoadSession(proxyHost, time.Now().UTC())
		if err != nil {
			return fmt.Errorf("no valid Teleport session found (run 'neo-tsh login' first): %w", err)
		}
		if sess.SSH == nil || sess.SSH.Cert == nil {
			return fmt.Errorf("stored session has no valid SSH user certificate (run 'neo-tsh login --force')")
		}
		if len(sess.SSHHostCAs) == 0 {
			return fmt.Errorf("no trusted SSH Host CA keys in %s (run 'neo-tsh login --force')", sess.Paths.KnownHosts)
		}

		proxyAddr, err = protocol.ParseProxyAddress(sess.Profile.WebProxyAddr)
		if err != nil {
			return err
		}
		rootCluster = sess.X509.TeleportCluster
		targetCluster = opts.Cluster
		if targetCluster == "" {
			targetCluster = sess.Profile.Cluster
		}
		if targetCluster == "" {
			targetCluster = rootCluster
		}
		clientCert = sess.ClientCert
		hostCAPEMs = sess.HostCAs
		sshHostCAs = sess.SSHHostCAs
		sshPrivKey = sess.Keys.SSHPrivateKey
		sshCert = sess.SSH.Cert
		sshPubAuth = sess.Keys.SSHPublicKeyAuth
		username = sess.Profile.Username
		if sess.Profile.SSHDialTimeout > 0 {
			dialTimeout = sess.Profile.SSHDialTimeout
		}
		if targetLogin == "" {
			if vis := protocol.VisiblePrincipals(sess.SSH.ValidPrincipals); len(vis) > 0 {
				targetLogin = vis[0]
			}
		}
	}

	if targetLogin == "" {
		if u, err := user.Current(); err == nil && u.Username != "" {
			targetLogin = u.Username
		}
	}

	// Check per-session MFA requirement (spec §5.2) — skipped for headless (already MFA-verified 1m cert).
	if !isHeadless {
		singleUseCert, err := maybePerformPerSessionSSHMFA(ctx, opts, r, proxyAddr, rootCluster, targetCluster, targetHost, targetLogin, username, clientCert, hostCAPEMs, sshPubAuth, debugf)
		if err != nil {
			return err
		}
		if singleUseCert != nil {
			sshCert = singleUseCert
		}
	}

	// Format target host:port (port 0 tells Teleport Proxy to resolve the node's default SSH port).
	port := opts.SSHPort
	if port <= 0 {
		port = 0
	}
	targetHostPort := net.JoinHostPort(targetHost, strconv.Itoa(port))

	// Show subtle spinner on interactive TTY while connecting; stay completely silent on piped exec!
	var dialSpin *ui.Spinner
	if r.IsTTYErr && (len(opts.SSHCommand) == 0 || opts.NoRemoteExec || opts.Debug) {
		dialSpin = r.StartSpinner(fmt.Sprintf("Connecting to %s@%s...", targetLogin, targetHost))
	}

	exitCode, err := sshclient.Run(ctx, sshclient.Config{
		ProxySSH: protocol.ProxySSHConfig{
			ProxyWebAddr:   proxyAddr.WebAddr,
			RootCluster:    rootCluster,
			TargetCluster:  targetCluster,
			TargetHostPort: targetHostPort,
			ClientCert:     clientCert,
			HostCAPEMs:     hostCAPEMs,
			DialTimeout:    dialTimeout,
			Debugf:         debugf,
		},
		Login:           targetLogin,
		TargetHost:      targetHost,
		TargetCluster:   targetCluster,
		SSHPrivateKey:   sshPrivKey,
		SSHCert:         sshCert,
		HostCAs:         sshHostCAs,
		Command:         opts.SSHCommand,
		AllocatePTY:     opts.TTYSet && opts.TTY,
		ForceNoPTY:      opts.TTYSet && !opts.TTY,
		NoRemoteExec:    opts.NoRemoteExec,
		Forwards:        forwards,
		ForwardAgent:    opts.ForwardAgent,
		EscapeSequences: opts.EnableEscapeSequences,
		Stdin:           r.In,
		Stdout:          r.Out,
		Stderr:          r.Err,
		OnConnected: func() {
			if dialSpin != nil {
				dialSpin.Stop()
				dialSpin = nil
			}
			if opts.NoRemoteExec && len(forwards) == 0 {
				r.StepOK("Connected", fmt.Sprintf("%s@%s (Ctrl+C to disconnect)", targetLogin, targetHost))
			}
		},
		OnForwardReady: func(spec sshclient.PortForwardSpec, listenAddr string) {
			if dialSpin != nil {
				dialSpin.Stop()
				dialSpin = nil
			}
			r.StepOK("Port forwarding active", fmt.Sprintf("%s %s %s (via %s)", listenAddr, r.GlyphArrow(), spec.TargetAddr(), targetHost))
		},
		Debugf: debugf,
	})
	if dialSpin != nil {
		dialSpin.Stop()
	}

	if err != nil {
		return err
	}
	if exitCode != 0 {
		return &RemoteExitError{Code: exitCode}
	}
	return nil
}

func parseSSHTarget(raw string) (login, host string) {
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		return strings.TrimSpace(raw[:at]), strings.TrimSpace(raw[at+1:])
	}
	return "", strings.TrimSpace(raw)
}

func maybePerformPerSessionSSHMFA(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	proxyAddr *protocol.ProxyAddress,
	rootCluster, targetCluster, targetHost, targetLogin, username string,
	clientCert tls.Certificate,
	hostCAPEMs [][]byte,
	sshPubAuth []byte,
	debugf func(string, ...any),
) (*ssh.Certificate, error) {
	grpcClient, err := protocol.NewAuthGRPCClient(protocol.AuthGRPCConfig{
		ProxyWebAddr: proxyAddr.WebAddr,
		ClusterName:  rootCluster,
		ClientCert:   clientCert,
		HostCAPEMs:   hostCAPEMs,
		Debugf:       debugf,
	})
	if err != nil {
		return nil, err
	}

	required, err := grpcClient.IsMFARequiredForNode(ctx, targetHost, targetLogin)
	if err != nil {
		// If cluster doesn't support IsMFARequired or node isn't found yet, let ProxySSH surface the error.
		debugf("IsMFARequired check returned: %v", err)
		return nil, nil
	}
	if !required {
		return nil, nil
	}

	r.StepInfo("Per-session MFA required", fmt.Sprintf("verifying identity for %s@%s", targetLogin, targetHost))

	mode := strings.ToLower(opts.MFAMode)
	if mode == "" {
		mode = "auto"
	}

	var browserListener *protocol.BrowserMFAListener
	if mode == "auto" || mode == "browser" || mode == "platform" {
		if bl, err := protocol.StartBrowserMFAListener(proxyAddr, opts.BindAddr, opts.Callback); err == nil {
			browserListener = bl
			defer browserListener.Close()
		}
	}
	redirectURL := ""
	if browserListener != nil {
		redirectURL = browserListener.RedirectURL()
	}

	ch, err := grpcClient.CreateSessionMFAChallenge(ctx, targetHost, targetLogin, redirectURL)
	if err != nil {
		return nil, fmt.Errorf("create per-session MFA challenge: %w", err)
	}
	if ch.MFARequiredEnum == 2 { // MFA_REQUIRED_NO
		return nil, nil
	}

	certReq := protocol.UserCertsRequest{
		Username:       username,
		Format:         "standard",
		RouteToCluster: targetCluster,
		NodeName:       targetHost,
		SSHLogin:       targetLogin,
		Usage:          protocol.CertUsageSSH,
		Purpose:        protocol.CertPurposeSingleUseCerts,
		SSHPublicKey:   sshPubAuth,
	}

	hasWebAuthn := ch.WebAuthn != nil
	hasBrowser := browserListener != nil && ch.BrowserRequestID != ""
	hasTOTP := ch.HasTOTP

	solveCTAP2 := func() (*protocol.WebAuthnAssertionResponse, error) {
		var touchSpin *ui.Spinner
		stopTouch := func() {
			if touchSpin != nil {
				touchSpin.Stop()
				touchSpin = nil
			}
		}
		defer stopTouch()
		return protocol.SolveWebAuthn(ctx, protocol.SolveWebAuthnOptions{
			Proxy:        proxyAddr,
			ExpectedRPID: ch.WebAuthn.PublicKey.RPID,
			Challenge:    ch.WebAuthn,
			OnDeviceReady: func(dev string) {
				r.StepInfo("Security key detected", dev)
			},
			OnTouchPrompt: func(dev string) {
				stopTouch()
				touchSpin = r.StartSpinner(fmt.Sprintf("Tap your security key (%s)...", dev))
			},
			PromptPIN: r.PromptPIN,
		})
	}

	solveBrowser := func() (*protocol.BrowserMFAResponse, error) {
		browserURL := browserListener.BrowserURL(ch.BrowserRequestID)
		lines := []string{
			r.Dim("Open this URL in your browser to complete per-session MFA:"),
			"",
			r.Cyan(browserURL),
		}
		if !strings.EqualFold(opts.Browser, "none") {
			_ = openBrowser(opts.Browser, browserURL)
		}
		fmt.Fprintln(r.Err)
		r.RenderBox(r.Err, "Per-Session Browser MFA", r.Accent, r.Border, lines)
		fmt.Fprintln(r.Err)
		spin := r.StartSpinner("Waiting for browser MFA callback...")
		br, err := browserListener.Wait(ctx, ch.BrowserRequestID)
		if err != nil {
			spin.Fail("Browser MFA failed", "")
			return nil, err
		}
		spin.Succeed("Per-session MFA verified", "browser assertion received")
		return br, nil
	}

	switch mode {
	case "browser", "platform":
		if !hasBrowser {
			return nil, fmt.Errorf("per-session Browser MFA was not offered by the cluster")
		}
		br, err := solveBrowser()
		if err != nil {
			return nil, err
		}
		certReq.BrowserMFAResp = br
	case "cross-platform":
		if !hasWebAuthn {
			return nil, fmt.Errorf("per-session WebAuthn challenge was not offered by the cluster")
		}
		wa, err := solveCTAP2()
		if err != nil {
			return nil, err
		}
		certReq.WebAuthnResp = wa
	case "otp":
		if !hasTOTP {
			return nil, fmt.Errorf("per-session TOTP challenge was not offered by the cluster")
		}
		code, err := r.PromptOTP()
		if err != nil {
			return nil, err
		}
		certReq.TOTPCode = code
	default: // "auto"
		if hasWebAuthn {
			devs, devErr := fido2.Enumerate()
			if devErr == nil && len(devs) > 0 {
				wa, err := solveCTAP2()
				if err == nil {
					certReq.WebAuthnResp = wa
					break
				}
				if !errors.Is(err, fido2.ErrNoCredentials) {
					return nil, err
				}
			}
		}
		if hasBrowser {
			br, err := solveBrowser()
			if err != nil {
				return nil, err
			}
			certReq.BrowserMFAResp = br
		} else if hasTOTP {
			code, err := r.PromptOTP()
			if err != nil {
				return nil, err
			}
			certReq.TOTPCode = code
		} else {
			return nil, fido2.ErrNoDevices
		}
	}

	certs, err := grpcClient.GenerateUserCerts(ctx, certReq)
	if err != nil {
		return nil, fmt.Errorf("issue single-use SSH certificate: %w", err)
	}
	parsed, err := protocol.ParseSSHUserCert(certs.SSH)
	if err != nil {
		return nil, fmt.Errorf("parse single-use SSH certificate: %w", err)
	}
	return parsed.Cert, nil
}

type headlessSSHCreds struct {
	proxyAddr     *protocol.ProxyAddress
	rootCluster   string
	targetCluster string
	keys          *protocol.KeyPair
	validated     *protocol.ValidatedLogin
	clientCert    tls.Certificate
	hostCAPEMs    [][]byte
	sshHostCAs    []ssh.PublicKey
}

func authenticateHeadlessForSSH(ctx context.Context, opts *Options, r *ui.Renderer, debugf func(string, ...any)) (*headlessSSHCreds, func(), error) {
	proxyRaw := strings.TrimSpace(opts.Proxy)
	if proxyRaw == "" {
		return nil, nil, fmt.Errorf("--proxy is required for --headless SSH")
	}
	proxyAddr, err := protocol.ParseProxyAddress(proxyRaw)
	if err != nil {
		return nil, nil, err
	}
	username := strings.TrimSpace(opts.User)
	if username == "" {
		if u, err := user.Current(); err == nil {
			username = u.Username
		}
	}

	if strings.EqualFold(opts.MLock, "auto") {
		_ = lockProcessMemory()
	}

	webClient := protocol.NewWebClient(protocol.WebClientOptions{
		Proxy:    proxyAddr,
		Insecure: opts.Insecure,
		Debugf:   debugf,
	})
	ping, err := webClient.Ping(ctx, "")
	if err != nil {
		return nil, nil, err
	}

	targetCluster := opts.Cluster
	if targetCluster == "" {
		targetCluster = ping.ClusterName
	}

	keys, err := protocol.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		protocol.ZeroBytes(keys.SSHPrivateKeyPEM)
		protocol.ZeroBytes(keys.TLSPrivateKeyPEM)
	}

	resp, err := executeHeadlessLogin(ctx, opts, r, webClient, proxyAddr, ping, keys, username, targetCluster)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	validated, err := protocol.ValidateLoginResponse(resp, keys, username, targetCluster, time.Now().UTC())
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	clientCert, err := tls.X509KeyPair(resp.TLSCert, keys.TLSPrivateKeyPEM)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	var hostCAPEMs [][]byte
	var sshHostCAs []ssh.PublicKey
	for _, hs := range validated.HostSigners {
		hostCAPEMs = append(hostCAPEMs, hs.TLSCerts...)
		for _, chk := range hs.CheckingKeys {
			if pub, _, _, _, err := ssh.ParseAuthorizedKey(chk); err == nil {
				sshHostCAs = append(sshHostCAs, pub)
			}
		}
	}

	return &headlessSSHCreds{
		proxyAddr:     proxyAddr,
		rootCluster:   ping.ClusterName,
		targetCluster: targetCluster,
		keys:          keys,
		validated:     validated,
		clientCert:    clientCert,
		hostCAPEMs:    hostCAPEMs,
		sshHostCAs:    sshHostCAs,
	}, cleanup, nil
}
