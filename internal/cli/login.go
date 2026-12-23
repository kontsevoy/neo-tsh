package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"syscall"
	"time"

	"neo-tsh/internal/fido2"
	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

func runLogin(ctx context.Context, opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}

	if err := applyMLock(opts.MLock, r); err != nil {
		return err
	}

	st, err := store.Open("")
	if err != nil {
		return err
	}

	// Resolve proxy address: --proxy -> active profile -> interactive prompt.
	proxyRaw := strings.TrimSpace(opts.Proxy)
	var existingProfile *store.Profile
	if proxyRaw == "" {
		if cur, err := st.CurrentProfileName(); err == nil && cur != "" {
			if prof, err := st.LoadProfile(cur); err == nil {
				existingProfile = prof
				proxyRaw = prof.WebProxyAddr
			}
		}
	}
	if proxyRaw == "" {
		if r.In != nil && r.IsTTYErr {
			proxyRaw, err = r.PromptText("Teleport proxy address (e.g. teleport.example.com)", "")
			if err != nil {
				return err
			}
		}
		if proxyRaw == "" {
			return fmt.Errorf("proxy address is required (pass --proxy=<host[:port]> or set $TELEPORT_PROXY)")
		}
	}

	proxyAddr, err := protocol.ParseProxyAddress(proxyRaw)
	if err != nil {
		return err
	}

	// Resolve username: --user -> active profile -> current OS user.
	username := strings.TrimSpace(opts.User)
	if username == "" && existingProfile != nil && existingProfile.Username != "" {
		username = existingProfile.Username
	}
	if username == "" {
		if prof, err := st.LoadProfile(proxyAddr.Host); err == nil && prof.Username != "" {
			username = prof.Username
		}
	}
	if username == "" {
		if u, err := user.Current(); err == nil && u.Username != "" {
			username = u.Username
		}
	}

	debugf := func(format string, args ...any) {
		if opts.Debug {
			fmt.Fprintf(r.Err, "  %s %s\n", r.Dim("[debug]"), r.Dim(fmt.Sprintf(format, args...)))
		}
	}

	// Header banner
	fmt.Fprintln(r.Err)
	fmt.Fprintf(r.Err, "%s %s  %s\n", r.Accent(r.GlyphBrand()), r.Bold("neo-login"), r.Dim(proxyAddr.WebAddr))
	if opts.Insecure {
		r.StepWarn("Insecure TLS mode", "proxy web certificate verification is disabled (--insecure)")
	}

	isHeadless := opts.Headless || strings.EqualFold(opts.Auth, "headless")
	if isHeadless && opts.Out != "" {
		return fmt.Errorf("cannot combine --headless with -o/--out: headless credentials are ephemeral and must remain in memory only")
	}

	// Check for an existing valid session if --force is not set, not headless, and -o is not requested.
	now := time.Now().UTC()
	if !isHeadless && !opts.Force && opts.Out == "" && opts.Identity == "" {
		if sess, err := st.LoadSession(proxyAddr.Host, now); err == nil {
			if username == "" || sess.Profile.Username == username {
				// If user requested cluster switch, access request, or kube cluster, handle via gRPC using valid session!
				needsReissue := (opts.Cluster != "" && opts.Cluster != sess.Profile.Cluster) ||
					opts.RequestID != "" ||
					len(opts.RequestRoles) > 0 ||
					opts.KubeCluster != ""

				if !needsReissue {
					r.StepOK("Session valid", fmt.Sprintf("reusing active credentials for %s@%s (use --force to re-authenticate)", sess.Profile.Username, sess.Profile.Cluster))
					renderSessionSummary(r, sessionSummary{
						ProxyAddr:      sess.Profile.WebProxyAddr,
						Cluster:        sess.Profile.Cluster,
						Username:       sess.Profile.Username,
						AuthConnector:  sess.Profile.AuthConnector,
						X509:           sess.X509,
						SSH:            sess.SSH,
						Paths:          sess.Paths,
						ActiveRequests: sess.X509.ActiveRequests,
						Verbose:        opts.Verbose,
						Reused:         true,
					})
					return nil
				}

				// Perform gRPC cluster switch / access request flow using existing valid credentials.
				return handlePostLoginGRPC(ctx, opts, r, st, proxyAddr, nil, sess, debugf)
			}
		}
	}

	// Step 1: Discover cluster via GET /webapi/ping
	webClient := protocol.NewWebClient(protocol.WebClientOptions{
		Proxy:    proxyAddr,
		Insecure: opts.Insecure,
		Debugf:   debugf,
	})

	pingConnector := opts.Auth
	if strings.EqualFold(pingConnector, "passwordless") || strings.EqualFold(pingConnector, "headless") || opts.Headless {
		// Use base /webapi/ping (spec §3.6: /webapi/ping/headless has reduced fields on v18).
		pingConnector = ""
	}

	spin := r.StartSpinner(fmt.Sprintf("Connecting to %s...", proxyAddr.WebAddr))
	ping, err := webClient.Ping(ctx, pingConnector)
	if err != nil {
		spin.Fail("Connection failed", proxyAddr.WebAddr)
		return err
	}

	connDetail := fmt.Sprintf("v%s %s TLS routing", ping.ServerVersion, r.GlyphDot())
	if ping.Edition != "" {
		connDetail = fmt.Sprintf("v%s %s %s %s TLS routing", ping.ServerVersion, r.GlyphDot(), ping.Edition, r.GlyphDot())
	}
	spin.Succeed("Connected to "+ping.ClusterName, connDetail)

	// Version check warning (non-fatal unless server rejects, skipped with --skip-version-check).
	if !opts.SkipVersionCheck && ping.MinClientVersion != "" {
		debugf("server version=%s min_client_version=%s", ping.ServerVersion, ping.MinClientVersion)
	}

	// Optional MOTD banner
	if ping.Auth.HasMOTD {
		if motd, err := webClient.MOTD(ctx); err == nil && strings.TrimSpace(motd) != "" {
			renderMOTD(r, motd)
		}
	}

	// Surface device trust warning upfront if enabled (spec §1).
	if !ping.Auth.DeviceTrust.Disabled {
		r.StepWarn("Device Trust active", "cluster requires Device Trust; server may reject v1 cert issuance")
	}

	// Resolve target cluster
	targetCluster := opts.Cluster
	if targetCluster == "" {
		targetCluster = ping.ClusterName
	}

	// Determine auth mode (local, passwordless, headless, or oidc/saml/github)
	authType, connectorName := resolveAuthMode(opts.Auth, opts.Headless, ping)
	debugf("selected authType=%q connector=%q second_factor=%q allow_headless=%v", authType, connectorName, ping.Auth.SecondFactor, ping.Auth.AllowHeadless)

	// Step 2: Generate ephemeral CSPRNG SSH + TLS keypairs locally.
	// In headless mode, lock memory (best-effort unless --mlock=off) and zero keys on exit.
	if authType == "headless" && strings.EqualFold(opts.MLock, "auto") {
		_ = syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
	}
	keys, err := protocol.GenerateKeyPair()
	if err != nil {
		return err
	}
	if authType == "headless" {
		defer func() {
			protocol.ZeroBytes(keys.SSHPrivateKeyPEM)
			protocol.ZeroBytes(keys.TLSPrivateKeyPEM)
		}()
	}

	var loginResp *protocol.CLILoginResponse
	switch authType {
	case "local":
		loginResp, err = executeLocalLogin(ctx, opts, r, webClient, proxyAddr, ping, keys, username, targetCluster, debugf)
	case "passwordless":
		loginResp, err = executePasswordlessLogin(ctx, opts, r, webClient, proxyAddr, ping, keys, targetCluster)
	case "headless":
		loginResp, err = executeHeadlessLogin(ctx, opts, r, webClient, proxyAddr, ping, keys, username, targetCluster)
	case "oidc", "saml", "github":
		loginResp, err = executeSSOLogin(ctx, opts, r, webClient, authType, connectorName, keys, targetCluster)
	default:
		return fmt.Errorf("unsupported authentication type %q reported by cluster", authType)
	}
	if err != nil {
		return err
	}

	// Step 3: Strict fail-closed certificate validation before touching disk.
	valSpin := r.StartSpinner("Verifying issued certificates...")
	expectedUser := ""
	if authType == "local" || authType == "headless" {
		expectedUser = username
	}
	validated, err := protocol.ValidateLoginResponse(loginResp, keys, expectedUser, targetCluster, time.Now().UTC())
	if err != nil {
		valSpin.Fail("Certificate validation failed", "")
		return fmt.Errorf("refusing to trust server credentials: %w", err)
	}
	valSpin.Succeed("Verified certificates", fmt.Sprintf("X.509 + SSH user certs signed by %s", validated.X509.IssuerCluster))

	// Headless security invariant (spec §3.6, 02-capabilities §3):
	// NEVER persist headless keys, certs, profile, or known_hosts to disk or ssh-agent.
	if authType == "headless" {
		renderSessionSummary(r, sessionSummary{
			ProxyAddr:      proxyAddr.WebAddr,
			Cluster:        targetCluster,
			ServerVersion:  ping.ServerVersion,
			Edition:        ping.Edition,
			Username:       validated.Username,
			AuthConnector:  "headless",
			X509:           validated.X509,
			SSH:            validated.SSH,
			ActiveRequests: validated.X509.ActiveRequests,
			Verbose:        opts.Verbose,
			Headless:       true,
		})
		return nil
	}

	// Step 4: Export (-o) or persist to ~/.tsh
	var savedPaths *store.SavedPaths
	var exportedFiles []string
	var agentLoaded bool

	if opts.Out != "" {
		// If --format=kubernetes and --kube-cluster was specified, issue a dedicated kube cert if needed.
		exportTLSCert := loginResp.TLSCert
		exportKeys := keys
		if opts.Format == "kubernetes" && opts.KubeCluster != "" {
			if cert, err := reissueKubeCert(ctx, proxyAddr, ping.ClusterName, validated, keys, loginResp.TLSCert, opts.KubeCluster, opts.TTLDuration, debugf); err == nil && len(cert) > 0 {
				exportTLSCert = cert
			}
		}

		exportedFiles, err = store.ExportIdentity(store.ExportOptions{
			OutPath:     opts.Out,
			Format:      opts.Format,
			Overwrite:   opts.Overwrite,
			Proxy:       proxyAddr,
			Cluster:     targetCluster,
			KubeCluster: opts.KubeCluster,
			Keys:        exportKeys,
			TLSCertPEM:  exportTLSCert,
			SSHCertRaw:  loginResp.Cert,
			HostSigners: validated.HostSigners,
		})
		if err != nil {
			return err
		}
		r.StepOK("Exported identity", fmt.Sprintf("%s (%s format, mode 0600)", strings.Join(exportedFiles, ", "), opts.Format))
	} else {
		// If -k only, only load into ssh-agent and do not write keys to disk?
		// Still save profile/CAs or follow tsh: load into agent first.
		if opts.AddKeysToAgent == "only" {
			loaded, agentErr := store.AddKeysToAgent(opts.AddKeysToAgent, keys, validated.SSH, fmt.Sprintf("teleport:%s@%s", validated.Username, targetCluster))
			if agentErr != nil {
				return agentErr
			}
			agentLoaded = loaded
			r.StepOK("Loaded into ssh-agent", "keys added to agent only (--add-keys-to-agent=only)")
		} else {
			savedPaths, err = st.SaveLogin(store.SaveLoginInput{
				Proxy:           proxyAddr,
				Ping:            ping,
				Keys:            keys,
				Response:        loginResp,
				Validated:       validated,
				SelectedCluster: targetCluster,
				AuthConnector:   connectorName,
				MFAMode:         opts.MFAMode,
				ActiveRequests:  validated.X509.ActiveRequests,
			})
			if err != nil {
				return err
			}

			if opts.AddKeysToAgent != "no" {
				loaded, agentErr := store.AddKeysToAgent(opts.AddKeysToAgent, keys, validated.SSH, fmt.Sprintf("teleport:%s@%s", validated.Username, targetCluster))
				if agentErr != nil {
					return agentErr
				}
				agentLoaded = loaded
			}
		}
	}

	// Step 5: Optional post-login Access Request / Request ID / KubeCluster reissue via Auth gRPC.
	if (len(opts.RequestRoles) > 0 || opts.RequestID != "") && opts.Out == "" && opts.AddKeysToAgent != "only" {
		if sess, err := st.LoadSession(proxyAddr.Host, time.Now().UTC()); err == nil {
			return handlePostLoginGRPC(ctx, opts, r, st, proxyAddr, ping, sess, debugf)
		}
	}

	// Step 6: Render beautiful Session Summary Card.
	renderSessionSummary(r, sessionSummary{
		ProxyAddr:      proxyAddr.WebAddr,
		Cluster:        targetCluster,
		ServerVersion:  ping.ServerVersion,
		Edition:        ping.Edition,
		Username:       validated.Username,
		AuthConnector:  connectorName,
		X509:           validated.X509,
		SSH:            validated.SSH,
		Paths:          savedPaths,
		ExportedFiles:  exportedFiles,
		AgentLoaded:    agentLoaded,
		ActiveRequests: validated.X509.ActiveRequests,
		Verbose:        opts.Verbose,
	})

	return nil
}

func resolveAuthMode(authFlag string, headlessFlag bool, ping *protocol.PingResponse) (authType string, connector string) {
	if headlessFlag || strings.EqualFold(authFlag, "headless") {
		return "headless", "headless"
	}
	if authFlag == "" {
		t := strings.ToLower(ping.Auth.Type)
		if t == "" {
			t = "local"
		}
		switch t {
		case "oidc":
			if ping.Auth.OIDC != nil {
				return "oidc", ping.Auth.OIDC.Name
			}
		case "saml":
			if ping.Auth.SAML != nil {
				return "saml", ping.Auth.SAML.Name
			}
		case "github":
			if ping.Auth.Github != nil {
				return "github", ping.Auth.Github.Name
			}
		case "local":
			if ping.Auth.Local != nil && strings.EqualFold(ping.Auth.Local.Name, "headless") && ping.Auth.AllowHeadless {
				return "headless", "headless"
			}
			if ping.Auth.Local != nil && strings.EqualFold(ping.Auth.Local.Name, "passwordless") && ping.Auth.AllowPasswordless {
				return "passwordless", "passwordless"
			}
			if ping.Auth.Local != nil && ping.Auth.Local.Name != "" {
				return "local", ping.Auth.Local.Name
			}
			return "local", "local"
		}
		return t, t
	}

	lower := strings.ToLower(authFlag)
	switch lower {
	case "local":
		return "local", "local"
	case "passwordless":
		return "passwordless", "passwordless"
	case "oidc", "saml", "github":
		return lower, lower
	}

	// Match named connector from ping metadata (oidc/saml/github)
	if ping.Auth.OIDC != nil && ping.Auth.OIDC.Name == authFlag {
		return "oidc", authFlag
	}
	for _, c := range ping.Auth.OIDCs {
		if c.Name == authFlag {
			return "oidc", authFlag
		}
	}
	if ping.Auth.SAML != nil && ping.Auth.SAML.Name == authFlag {
		return "saml", authFlag
	}
	for _, c := range ping.Auth.SAMLs {
		if c.Name == authFlag {
			return "saml", authFlag
		}
	}
	if ping.Auth.Github != nil && ping.Auth.Github.Name == authFlag {
		return "github", authFlag
	}
	for _, c := range ping.Auth.Githubs {
		if c.Name == authFlag {
			return "github", authFlag
		}
	}

	// Fall back to ping's resolved auth.type (since /webapi/ping/:connector resolves connector type!)
	if t := strings.ToLower(ping.Auth.Type); t == "oidc" || t == "saml" || t == "github" || t == "local" {
		return t, authFlag
	}
	return "local", authFlag
}

func executeLocalLogin(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	proxyAddr *protocol.ProxyAddress,
	ping *protocol.PingResponse,
	keys *protocol.KeyPair,
	username string,
	targetCluster string,
	debugf func(string, ...any),
) (*protocol.CLILoginResponse, error) {
	if username == "" {
		if r.IsTTYErr {
			var err error
			username, err = r.PromptText("Teleport username", "")
			if err != nil {
				return nil, err
			}
		}
		if username == "" {
			return nil, fmt.Errorf("username is required for local login (pass --user=<username>)")
		}
	}

	password, err := r.PromptPassword(username, ping.ClusterName)
	if err != nil {
		return nil, err
	}

	// Pre-start loopback Browser MFA callback listener when browser MFA is allowed by --mfa-mode.
	mode := strings.ToLower(opts.MFAMode)
	if mode == "" {
		mode = "auto"
	}
	var browserListener *protocol.BrowserMFAListener
	if mode == "auto" || mode == "browser" || mode == "platform" {
		bl, blErr := protocol.StartBrowserMFAListener(proxyAddr, opts.BindAddr, opts.Callback)
		if blErr != nil {
			if mode == "browser" || mode == "platform" {
				return nil, blErr
			}
			debugf("could not pre-start browser MFA listener: %v", blErr)
		} else {
			browserListener = bl
			defer browserListener.Close()
		}
	}

	beginReq := protocol.MFAChallengeRequest{
		User: username,
		Pass: password,
	}
	if browserListener != nil {
		beginReq.BrowserMFATSHRedirectURL = browserListener.RedirectURL()
	}

	beginSpin := r.StartSpinner("Checking credentials...")
	challenge, err := webClient.BeginLocalMFAReq(ctx, beginReq)
	if err != nil {
		beginSpin.Fail("Authentication failed", "")
		return nil, err
	}
	beginSpin.Stop()

	compat := opts.CertFormat
	if compat == "" {
		compat = "standard"
	}

	baseFinishReq := func() protocol.AuthenticateSSHUserRequest {
		return protocol.AuthenticateSSHUserRequest{
			User:              username,
			Password:          password,
			SSHPubKey:         keys.SSHPublicKeyAuth,
			TLSPubKey:         keys.TLSPublicKeyPEM,
			TTL:               opts.TTLDuration,
			Compatibility:     compat,
			RouteToCluster:    targetCluster,
			KubernetesCluster: opts.KubeCluster,
		}
	}

	expectedRPID := ""
	if ping.Auth.Webauthn != nil {
		expectedRPID = ping.Auth.Webauthn.RPID
	}

	// Dispatch based on --mfa-mode and server-offered challenges.
	switch mode {
	case "browser", "platform":
		if challenge.BrowserChallenge == nil || challenge.BrowserChallenge.RequestID == "" {
			return nil, fmt.Errorf("server did not offer a Browser MFA challenge (cluster requires allow_cli_auth_via_browser: true and a registered WebAuthn device; try --mfa-mode=cross-platform or --mfa-mode=otp)")
		}
		return finishWithBrowserMFA(ctx, opts, r, webClient, browserListener, challenge.BrowserChallenge.RequestID, baseFinishReq())

	case "cross-platform":
		if challenge.WebauthnChallenge == nil {
			return nil, fmt.Errorf("server did not offer a WebAuthn challenge for user %q (try --mfa-mode=otp or register a FIDO2 security key)", username)
		}
		return finishWithWebAuthnCTAP2(ctx, r, webClient, proxyAddr, expectedRPID, false, challenge.WebauthnChallenge, baseFinishReq())

	case "otp":
		if !challenge.TOTPChallenge {
			return nil, fmt.Errorf("server did not offer a TOTP challenge for user %q (try --mfa-mode=auto, --mfa-mode=cross-platform, or --mfa-mode=browser)", username)
		}
		return finishWithTOTP(ctx, r, webClient, true, baseFinishReq())

	default: // "auto"
		hasWebAuthn := challenge.WebauthnChallenge != nil
		hasBrowser := browserListener != nil && challenge.BrowserChallenge != nil && challenge.BrowserChallenge.RequestID != ""
		hasTOTP := challenge.TOTPChallenge || strings.EqualFold(ping.Auth.SecondFactor, "otp")

		if hasWebAuthn {
			devs, devErr := fido2.Enumerate()
			debugf("FIDO2 HID scan: %d device(s), err=%v, hasBrowser=%v, hasTOTP=%v", len(devs), devErr, hasBrowser, hasTOTP)
			if devErr == nil && len(devs) > 0 {
				resp, waErr := finishWithWebAuthnCTAP2(ctx, r, webClient, proxyAddr, expectedRPID, false, challenge.WebauthnChallenge, baseFinishReq())
				if waErr == nil {
					return resp, nil
				}
				if errors.Is(waErr, fido2.ErrNoCredentials) {
					if hasBrowser {
						r.StepInfo("Security key did not match", "falling back to Browser MFA")
						return finishWithBrowserMFA(ctx, opts, r, webClient, browserListener, challenge.BrowserChallenge.RequestID, baseFinishReq())
					}
					if hasTOTP {
						r.StepInfo("Security key did not match", "falling back to TOTP")
						return finishWithTOTP(ctx, r, webClient, true, baseFinishReq())
					}
				}
				return nil, waErr
			}

			// No accessible HID key attached (or hidraw EACCES) -> fall back seamlessly if possible.
			if hasBrowser {
				if devErr != nil {
					debugf("HID permission error bypassed via Browser MFA: %v", devErr)
				}
				return finishWithBrowserMFA(ctx, opts, r, webClient, browserListener, challenge.BrowserChallenge.RequestID, baseFinishReq())
			}
			if hasTOTP {
				return finishWithTOTP(ctx, r, webClient, true, baseFinishReq())
			}
			if devErr != nil {
				return nil, devErr
			}
			return nil, fido2.ErrNoDevices
		}

		if hasBrowser {
			return finishWithBrowserMFA(ctx, opts, r, webClient, browserListener, challenge.BrowserChallenge.RequestID, baseFinishReq())
		}
		if hasTOTP {
			return finishWithTOTP(ctx, r, webClient, true, baseFinishReq())
		}
		// Password-only (second_factor: off)
		return finishWithTOTP(ctx, r, webClient, false, baseFinishReq())
	}
}

func executePasswordlessLogin(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	proxyAddr *protocol.ProxyAddress,
	ping *protocol.PingResponse,
	keys *protocol.KeyPair,
	targetCluster string,
) (*protocol.CLILoginResponse, error) {
	if !ping.Auth.AllowPasswordless {
		return nil, fmt.Errorf("passwordless login is disabled on cluster %q", ping.ClusterName)
	}

	beginSpin := r.StartSpinner("Starting passwordless ceremony...")
	challenge, err := webClient.BeginLocalMFAReq(ctx, protocol.MFAChallengeRequest{
		Passwordless: true,
	})
	if err != nil {
		beginSpin.Fail("Passwordless begin failed", "")
		return nil, err
	}
	beginSpin.Stop()

	if challenge.WebauthnChallenge == nil {
		return nil, fmt.Errorf("server did not return a WebAuthn challenge for passwordless login")
	}

	expectedRPID := ""
	if ping.Auth.Webauthn != nil {
		expectedRPID = ping.Auth.Webauthn.RPID
	}
	compat := opts.CertFormat
	if compat == "" {
		compat = "standard"
	}

	req := protocol.AuthenticateSSHUserRequest{
		User:              "", // Spec §3.4: empty user triggers passwordless finish on server.
		SSHPubKey:         keys.SSHPublicKeyAuth,
		TLSPubKey:         keys.TLSPublicKeyPEM,
		TTL:               opts.TTLDuration,
		Compatibility:     compat,
		RouteToCluster:    targetCluster,
		KubernetesCluster: opts.KubeCluster,
	}

	return finishWithWebAuthnCTAP2(ctx, r, webClient, proxyAddr, expectedRPID, true, challenge.WebauthnChallenge, req)
}

func executeHeadlessLogin(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	proxyAddr *protocol.ProxyAddress,
	ping *protocol.PingResponse,
	keys *protocol.KeyPair,
	username string,
	targetCluster string,
) (*protocol.CLILoginResponse, error) {
	// Spec §3.6: require allow_headless == true and WebAuthn configured with rp_id; fail closed otherwise.
	if !ping.Auth.AllowHeadless {
		return nil, fmt.Errorf("headless login is disabled on cluster %q (auth_service.authentication.headless must be enabled)", ping.ClusterName)
	}
	if ping.Auth.Webauthn == nil || ping.Auth.Webauthn.RPID == "" {
		return nil, fmt.Errorf("headless login requires WebAuthn to be configured on cluster %q", ping.ClusterName)
	}

	if username == "" {
		if r.IsTTYErr {
			var err error
			username, err = r.PromptText("Teleport username", "")
			if err != nil {
				return nil, err
			}
		}
		if username == "" {
			return nil, fmt.Errorf("username is required for headless login (pass --user=<username>)")
		}
	}

	headlessID := protocol.DeriveHeadlessID(keys.SSHPublicKeyAuth)
	approvalURL := protocol.HeadlessApprovalURL(proxyAddr, headlessID)

	rows := []ui.KV{
		{Key: "Request ID", Value: r.Bold(headlessID)},
		{Key: "User", Value: r.Bold(username)},
		{Key: "Web UI", Value: r.Cyan(approvalURL)},
		{Key: "CLI Approve", Value: r.Dim(fmt.Sprintf("neo-login headless approve --proxy=%s %s", proxyAddr.WebAddr, headlessID))},
		{Key: "tsh Approve", Value: r.Dim(fmt.Sprintf("tsh headless approve --user=%s --proxy=%s %s", username, proxyAddr.WebAddr, headlessID))},
	}
	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, "Headless Authentication — Approval Required", r.Accent, r.Border, r.RenderKVLines(rows))
	fmt.Fprintln(r.Err)

	compat := opts.CertFormat
	if compat == "" {
		compat = "standard"
	}

	waitSpin := r.StartSpinner("Waiting for headless approval from another authenticated device (up to 180s)...")
	resp, err := webClient.HeadlessLogin(ctx, protocol.HeadlessLoginRequest{
		User:              username,
		HeadlessID:        headlessID,
		SSHPubKey:         keys.SSHPublicKeyAuth,
		TLSPubKey:         keys.TLSPublicKeyPEM,
		TTL:               opts.TTLDuration,
		Compatibility:     compat,
		RouteToCluster:    targetCluster,
		KubernetesCluster: opts.KubeCluster,
	})
	if err != nil {
		waitSpin.Fail("Headless login failed", "")
		return nil, err
	}
	waitSpin.Succeed("Headless login approved", fmt.Sprintf("%s via remote WebAuthn MFA", resp.Username))
	return resp, nil
}

func finishWithWebAuthnCTAP2(
	ctx context.Context,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	proxyAddr *protocol.ProxyAddress,
	expectedRPID string,
	passwordless bool,
	challenge *protocol.WebAuthnCredentialAssertion,
	req protocol.AuthenticateSSHUserRequest,
) (*protocol.CLILoginResponse, error) {
	var touchSpin *ui.Spinner
	stopTouch := func() {
		if touchSpin != nil {
			touchSpin.Stop()
			touchSpin = nil
		}
	}
	defer stopTouch()

	assertion, err := protocol.SolveWebAuthn(ctx, protocol.SolveWebAuthnOptions{
		Proxy:        proxyAddr,
		ExpectedRPID: expectedRPID,
		Passwordless: passwordless,
		Challenge:    challenge,
		OnDeviceReady: func(deviceName string) {
			r.StepInfo("Security key detected", deviceName)
		},
		OnTouchPrompt: func(deviceName string) {
			stopTouch()
			touchSpin = r.StartSpinner(fmt.Sprintf("Tap your security key (%s)...", deviceName))
		},
		PromptPIN: func(deviceName string, retries int) (string, error) {
			stopTouch()
			return r.PromptPIN(deviceName, retries)
		},
		SelectAccount: func(accounts []fido2.AssertionResult) (int, error) {
			stopTouch()
			choices := make([]ui.AccountChoice, 0, len(accounts))
			for _, a := range accounts {
				choices = append(choices, ui.AccountChoice{
					Name:        a.UserName,
					DisplayName: a.UserDisplayName,
				})
			}
			return r.PromptAccountSelect(choices)
		},
	})
	stopTouch()
	if err != nil {
		return nil, err
	}

	finSpin := r.StartSpinner("Issuing session certificates...")
	req.WebAuthnChallengeResponse = assertion
	resp, err := webClient.FinishLocalLogin(ctx, req)
	if err != nil {
		finSpin.Fail("Authentication rejected", "")
		return nil, err
	}
	modeLabel := "local + WebAuthn"
	if passwordless {
		modeLabel = "passwordless WebAuthn"
	}
	finSpin.Succeed("Authenticated", fmt.Sprintf("%s via %s", resp.Username, modeLabel))
	return resp, nil
}

func finishWithBrowserMFA(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	listener *protocol.BrowserMFAListener,
	requestID string,
	req protocol.AuthenticateSSHUserRequest,
) (*protocol.CLILoginResponse, error) {
	browserURL := listener.BrowserURL(requestID)

	lines := []string{
		r.Dim("Open this URL in your browser to complete WebAuthn / passkey MFA:"),
		"",
		r.Cyan(browserURL),
	}
	if strings.EqualFold(opts.Browser, "none") {
		lines = append(lines, "", r.Dim("Browser auto-open disabled (--browser=none)."))
	} else if err := openBrowser(opts.Browser, browserURL); err != nil {
		lines = append(lines, "", r.Dim("Could not launch browser automatically; copy the link above."))
	} else {
		lines = append(lines, "", r.Dim("Browser launched automatically."))
	}
	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, "Browser MFA Verification", r.Accent, r.Border, lines)
	fmt.Fprintln(r.Err)

	waitSpin := r.StartSpinner("Waiting for browser MFA callback (up to 180s)...")
	browserResp, err := listener.Wait(ctx, requestID)
	if err != nil {
		waitSpin.Fail("Browser MFA failed", "")
		return nil, err
	}
	waitSpin.Succeed("Browser MFA verified", "received WebAuthn assertion")

	finSpin := r.StartSpinner("Issuing session certificates...")
	req.BrowserResponse = browserResp
	resp, err := webClient.FinishLocalLogin(ctx, req)
	if err != nil {
		finSpin.Fail("Authentication rejected", "")
		return nil, err
	}
	finSpin.Succeed("Authenticated", fmt.Sprintf("%s via local + Browser MFA", resp.Username))
	return resp, nil
}

func finishWithTOTP(
	ctx context.Context,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	needsTOTP bool,
	req protocol.AuthenticateSSHUserRequest,
) (*protocol.CLILoginResponse, error) {
	maxAttempts := 1
	if needsTOTP && r.IsTTYErr {
		maxAttempts = 3
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if needsTOTP {
			otpCode, err := r.PromptOTP()
			if err != nil {
				return nil, err
			}
			req.TOTPCode = otpCode
		}

		finSpin := r.StartSpinner("Issuing session certificates...")
		resp, err := webClient.FinishLocalLogin(ctx, req)
		if err == nil {
			finSpin.Succeed("Authenticated", fmt.Sprintf("%s via local%s", resp.Username, func() string {
				if needsTOTP {
					return " + TOTP"
				}
				return ""
			}()))
			return resp, nil
		}

		lastErr = err
		finSpin.Fail("Authentication rejected", "")

		if needsTOTP && attempt < maxAttempts {
			var apiErr *protocol.APIError
			if errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 403) {
				r.StepWarn("Invalid or already-used OTP code", fmt.Sprintf("attempt %d/%d — wait for a fresh 6-digit code and try again", attempt, maxAttempts))
				continue
			}
		}
		break
	}
	return nil, lastErr
}

func executeSSOLogin(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	webClient *protocol.WebClient,
	protoName string,
	connectorName string,
	keys *protocol.KeyPair,
	targetCluster string,
) (*protocol.CLILoginResponse, error) {
	compat := opts.CertFormat
	if compat == "" {
		compat = "standard"
	}

	var waitSpin *ui.Spinner
	defer func() {
		if waitSpin != nil {
			waitSpin.Stop()
		}
	}()

	resp, err := webClient.LoginSSO(ctx, protocol.SSOLoginOptions{
		Protocol:          protoName,
		ConnectorID:       connectorName,
		Keys:              keys,
		TTL:               opts.TTLDuration,
		Compatibility:     compat,
		RouteToCluster:    targetCluster,
		KubernetesCluster: opts.KubeCluster,
		ClientVersion:     Version,
		BindAddr:          opts.BindAddr,
		CallbackOverride:  opts.Callback,
		OnAuthURL: func(authURL string) {
			lines := []string{
				r.Dim("Open this URL in your browser to complete SSO login:"),
				"",
				r.Cyan(authURL),
			}
			if strings.EqualFold(opts.Browser, "none") {
				lines = append(lines, "", r.Dim("Browser auto-open disabled (--browser=none)."))
			} else if err := openBrowser(opts.Browser, authURL); err != nil {
				lines = append(lines, "", r.Dim("Could not launch browser automatically; copy the link above."))
			} else {
				lines = append(lines, "", r.Dim("Browser launched automatically."))
			}
			fmt.Fprintln(r.Err)
			r.RenderBox(r.Err, fmt.Sprintf("SSO Authentication (%s)", strings.ToUpper(protoName)), r.Accent, r.Border, lines)
			fmt.Fprintln(r.Err)
			waitSpin = r.StartSpinner("Waiting for browser callback (up to 180s)...")
		},
	})
	if err != nil {
		if waitSpin != nil {
			waitSpin.Fail("SSO login failed", "")
		}
		return nil, err
	}
	if waitSpin != nil {
		waitSpin.Succeed("Authenticated", fmt.Sprintf("%s via %s SSO", resp.Username, strings.ToUpper(protoName)))
	}
	return resp, nil
}

func handlePostLoginGRPC(
	ctx context.Context,
	opts *Options,
	r *ui.Renderer,
	st *store.Store,
	proxyAddr *protocol.ProxyAddress,
	ping *protocol.PingResponse,
	sess *store.ActiveSession,
	debugf func(string, ...any),
) error {
	grpcClient, err := protocol.NewAuthGRPCClient(protocol.AuthGRPCConfig{
		ProxyWebAddr: proxyAddr.WebAddr,
		ClusterName:  sess.X509.TeleportCluster,
		ClientCert:   sess.ClientCert,
		HostCAPEMs:   sess.HostCAs,
		Debugf:       debugf,
	})
	if err != nil {
		return err
	}

	targetCluster := opts.Cluster
	if targetCluster == "" {
		targetCluster = sess.Profile.Cluster
	}

	activeReqs := append([]string(nil), sess.X509.ActiveRequests...)

	// Create Access Request if --request-roles specified
	if len(opts.RequestRoles) > 0 {
		spin := r.StartSpinner(fmt.Sprintf("Creating access request for roles [%s]...", strings.Join(opts.RequestRoles, ", ")))
		ar, err := grpcClient.CreateAccessRequest(ctx, sess.Profile.Username, opts.RequestRoles, opts.RequestReason, opts.RequestReviewers)
		if err != nil {
			spin.Fail("Access request failed", "")
			return err
		}
		spin.Succeed("Access request created", fmt.Sprintf("ID %s (%s)", ar.ID, ar.State))

		if opts.RequestNoWait {
			renderAccessRequestCard(r, ar)
			return nil
		}

		// Poll until resolved (spec §5.4: polling is the v1-compatible way to await resolution).
		pollSpin := r.StartSpinner(fmt.Sprintf("Waiting for approval of request %s...", ar.ID))
		ticker := time.NewTicker(1500 * time.Millisecond)
		defer ticker.Stop()
		for ar.State == protocol.RequestStatePending {
			select {
			case <-ctx.Done():
				pollSpin.Fail("Cancelled while waiting", ar.ID)
				return ctx.Err()
			case <-ticker.C:
				updated, err := grpcClient.GetAccessRequest(ctx, ar.ID)
				if err == nil {
					ar = updated
				}
			}
		}
		if ar.State != protocol.RequestStateApproved {
			pollSpin.Fail("Access request "+ar.State.String(), ar.ResolveReason)
			renderAccessRequestCard(r, ar)
			return fmt.Errorf("access request %s was %s", ar.ID, ar.State)
		}
		pollSpin.Succeed("Access request approved", ar.ID)
		activeReqs = appendUnique(activeReqs, ar.ID)
	}

	if opts.RequestID != "" {
		activeReqs = appendUnique(activeReqs, opts.RequestID)
	}

	// Reissue certificates with updated cluster / access requests / kube cluster.
	reSpin := r.StartSpinner(fmt.Sprintf("Reissuing certificates for %s...", targetCluster))
	var expires time.Time
	if opts.TTLSet {
		expires = time.Now().UTC().Add(opts.TTLDuration)
	}
	compat := opts.CertFormat
	if compat == "" {
		compat = "standard"
	}

	reissued, err := grpcClient.GenerateUserCerts(ctx, protocol.UserCertsRequest{
		Username:          sess.Profile.Username,
		Expires:           expires,
		Format:            compat,
		RouteToCluster:    targetCluster,
		AccessRequests:    activeReqs,
		KubernetesCluster: opts.KubeCluster,
		Usage:             protocol.CertUsageAll,
		Purpose:           protocol.CertPurposeLoginCerts,
		SSHPublicKey:      sess.Keys.SSHPublicKeyAuth,
		TLSPublicKey:      sess.Keys.TLSPublicKeyPEM,
	})
	if err != nil {
		reSpin.Fail("Certificate reissue failed", "")
		return err
	}

	resp := &protocol.CLILoginResponse{
		Username: sess.Profile.Username,
		Cert:     reissued.SSH,
		TLSCert:  reissued.TLS,
		HostSigners: []protocol.HostSigner{
			{
				DomainName:   targetCluster,
				TLSCerts:     sess.HostCAs,
				CheckingKeys: reissued.SSHCACerts,
			},
		},
	}
	if len(reissued.TLSCACerts) > 0 {
		resp.HostSigners[0].TLSCerts = reissued.TLSCACerts
	}

	validated, err := protocol.ValidateLoginResponse(resp, sess.Keys, sess.Profile.Username, targetCluster, time.Now().UTC())
	if err != nil {
		reSpin.Fail("Reissued cert validation failed", "")
		return err
	}
	reSpin.Succeed("Certificates reissued", fmt.Sprintf("cluster %s", targetCluster))

	savedPaths, err := st.SaveLogin(store.SaveLoginInput{
		Proxy:           proxyAddr,
		Ping:            ping,
		Keys:            sess.Keys,
		Response:        resp,
		Validated:       validated,
		SelectedCluster: targetCluster,
		AuthConnector:   sess.Profile.AuthConnector,
		MFAMode:         opts.MFAMode,
		ActiveRequests:  validated.X509.ActiveRequests,
	})
	if err != nil {
		return err
	}

	renderSessionSummary(r, sessionSummary{
		ProxyAddr:      proxyAddr.WebAddr,
		Cluster:        targetCluster,
		Username:       validated.Username,
		AuthConnector:  sess.Profile.AuthConnector,
		X509:           validated.X509,
		SSH:            validated.SSH,
		Paths:          savedPaths,
		ActiveRequests: validated.X509.ActiveRequests,
		Verbose:        opts.Verbose,
	})
	return nil
}

func reissueKubeCert(
	ctx context.Context,
	proxyAddr *protocol.ProxyAddress,
	rootCluster string,
	validated *protocol.ValidatedLogin,
	keys *protocol.KeyPair,
	tlsCertPEM []byte,
	kubeCluster string,
	ttl time.Duration,
	debugf func(string, ...any),
) ([]byte, error) {
	var hostCAs [][]byte
	for _, hs := range validated.HostSigners {
		hostCAs = append(hostCAs, hs.TLSCerts...)
	}
	clientCert, err := parseTLSKeyPair(tlsCertPEM, keys.TLSPrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	client, err := protocol.NewAuthGRPCClient(protocol.AuthGRPCConfig{
		ProxyWebAddr: proxyAddr.WebAddr,
		ClusterName:  rootCluster,
		ClientCert:   clientCert,
		HostCAPEMs:   hostCAs,
		Debugf:       debugf,
	})
	if err != nil {
		return nil, err
	}
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().UTC().Add(ttl)
	}
	certs, err := client.GenerateUserCerts(ctx, protocol.UserCertsRequest{
		Username:          validated.Username,
		Expires:           exp,
		RouteToCluster:    rootCluster,
		KubernetesCluster: kubeCluster,
		Usage:             protocol.CertUsageKubernetes,
		TLSPublicKey:      keys.TLSPublicKeyPEM,
	})
	if err != nil {
		return nil, err
	}
	return certs.TLS, nil
}

type sessionSummary struct {
	ProxyAddr      string
	Cluster        string
	ServerVersion  string
	Edition        string
	Username       string
	AuthConnector  string
	X509           *protocol.ParsedX509Identity
	SSH            *protocol.ParsedSSHCert
	Paths          *store.SavedPaths
	ExportedFiles  []string
	AgentLoaded    bool
	ActiveRequests []string
	Verbose        bool
	Reused         bool
	Headless       bool
}

func renderSessionSummary(r *ui.Renderer, s sessionSummary) {
	var rows []ui.KV

	proxyVal := r.Cyan(s.ProxyAddr)
	if s.ServerVersion != "" {
		proxyVal += "  " + r.Dim("v"+s.ServerVersion)
	}
	rows = append(rows, ui.KV{Key: "Proxy", Value: proxyVal})
	rows = append(rows, ui.KV{Key: "Cluster", Value: r.Bold(s.Cluster)})

	userVal := r.Bold(s.Username)
	if s.AuthConnector != "" {
		userVal += "  " + r.Dim("via "+s.AuthConnector)
	}
	rows = append(rows, ui.KV{Key: "User", Value: userVal})

	if s.X509 != nil && len(s.X509.Roles) > 0 {
		pills := make([]string, 0, len(s.X509.Roles))
		for _, role := range s.X509.Roles {
			pills = append(pills, r.Pill(role))
		}
		rows = append(rows, ui.KV{Key: "Roles", Value: strings.Join(pills, " ")})
	}

	var principals []string
	if s.SSH != nil && len(s.SSH.ValidPrincipals) > 0 {
		principals = s.SSH.ValidPrincipals
	} else if s.X509 != nil {
		principals = s.X509.Principals
	}
	if !s.Verbose {
		principals = protocol.VisiblePrincipals(principals)
	}
	if len(principals) > 0 {
		rows = append(rows, ui.KV{Key: "Logins", Value: strings.Join(principals, r.Dim(", "))})
	}

	if s.X509 != nil && !s.X509.NotAfter.IsZero() {
		remSec := int64(time.Until(s.X509.NotAfter).Seconds())
		remStr := ui.FormatDurationHuman(remSec)
		expFormatted := s.X509.NotAfter.Local().Format("Jan 02 15:04 MST")
		colorFn := r.Green
		if remSec < 600 {
			colorFn = r.Yellow
		}
		rows = append(rows, ui.KV{
			Key:   "Valid until",
			Value: fmt.Sprintf("%s  %s", expFormatted, colorFn("("+remStr+" remaining)")),
		})
	}

	if len(s.ActiveRequests) > 0 {
		rows = append(rows, ui.KV{Key: "Requests", Value: r.Accent(strings.Join(s.ActiveRequests, ", "))})
	}

	if s.Headless {
		rows = append(rows, ui.KV{Key: "Storage", Value: r.Yellow("in-memory only (stateless; nothing persisted to disk)")})
	} else if len(s.ExportedFiles) > 0 {
		rows = append(rows, ui.KV{Key: "Identity", Value: strings.Join(s.ExportedFiles, ", ")})
	} else if s.Paths != nil {
		rows = append(rows, ui.KV{Key: "Profile", Value: r.Dim(s.Paths.ProfileYAML)})
	}

	if s.AgentLoaded {
		rows = append(rows, ui.KV{Key: "SSH Agent", Value: r.Green("loaded")})
	}

	if s.Verbose && s.X509 != nil {
		rows = append(rows, ui.KV{})
		if s.X509.LoginIP != "" {
			rows = append(rows, ui.KV{Key: "Login IP", Value: r.Dim(s.X509.LoginIP)})
		}
		if s.X509.UserType != "" {
			rows = append(rows, ui.KV{Key: "User Type", Value: r.Dim(s.X509.UserType)})
		}
		if s.X509.MFAVerified != "" {
			rows = append(rows, ui.KV{Key: "MFA Device", Value: r.Dim(s.X509.MFAVerified)})
		}
		if s.X509.KubeCluster != "" {
			rows = append(rows, ui.KV{Key: "Kube Cluster", Value: r.Cyan(s.X509.KubeCluster)})
		}
		if s.SSH != nil {
			var caps []string
			if s.SSH.PermitPTY {
				caps = append(caps, "pty")
			}
			if s.SSH.PermitPortForwarding {
				caps = append(caps, "port-forwarding")
			}
			if s.SSH.PermitAgentForwarding {
				caps = append(caps, "agent-forwarding")
			}
			if s.SSH.PermitX11Forwarding {
				caps = append(caps, "x11")
			}
			if len(caps) > 0 {
				rows = append(rows, ui.KV{Key: "Extensions", Value: r.Dim(strings.Join(caps, ", "))})
			}
		}
		if s.Paths != nil {
			rows = append(rows, ui.KV{Key: "TLS Cert", Value: r.Dim(s.Paths.TLSCert)})
			rows = append(rows, ui.KV{Key: "SSH Cert", Value: r.Dim(s.Paths.SSHCert)})
			rows = append(rows, ui.KV{Key: "Host CA", Value: r.Dim(s.Paths.CAPath)})
		}
	}

	title := r.GlyphOK() + " Logged in"
	if s.Headless {
		title = r.GlyphOK() + " Headless session approved (ephemeral)"
	} else if s.Reused {
		title = r.GlyphOK() + " Active session"
	}

	fmt.Fprintln(r.Out)
	r.RenderBox(r.Out, title, r.GreenBold, r.Border, r.RenderKVLines(rows))
	fmt.Fprintln(r.Out)
}

func renderMOTD(r *ui.Renderer, motd string) {
	var lines []string
	for _, raw := range strings.Split(strings.TrimSpace(motd), "\n") {
		if raw == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, ui.WrapText(raw, r.Width-8)...)
	}
	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, "Message of the Day", r.YellowBold, r.Border, lines)
}

func renderAccessRequestCard(r *ui.Renderer, ar *protocol.AccessRequest) {
	rows := []ui.KV{
		{Key: "Request ID", Value: r.Bold(ar.ID)},
		{Key: "User", Value: ar.User},
		{Key: "Roles", Value: strings.Join(ar.Roles, ", ")},
		{Key: "State", Value: r.YellowBold(ar.State.String())},
	}
	if ar.RequestReason != "" {
		rows = append(rows, ui.KV{Key: "Reason", Value: ar.RequestReason})
	}
	if ar.ResolveReason != "" {
		rows = append(rows, ui.KV{Key: "Resolution", Value: ar.ResolveReason})
	}
	fmt.Fprintln(r.Out)
	r.RenderBox(r.Out, "Access Request", r.Accent, r.Border, r.RenderKVLines(rows))
	fmt.Fprintln(r.Out)
}

func openBrowser(browserFlag, targetURL string) error {
	var cmd *exec.Cmd
	if browserFlag != "" && !strings.EqualFold(browserFlag, "none") {
		cmd = exec.Command(browserFlag, targetURL)
	} else {
		switch runtime.GOOS {
		case "darwin":
			cmd = exec.Command("open", targetURL)
		case "windows":
			cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
		default:
			cmd = exec.Command("xdg-open", targetURL)
		}
	}
	return cmd.Start()
}

func applyMLock(mode string, r *ui.Renderer) error {
	switch strings.ToLower(mode) {
	case "", "off", "auto":
		return nil
	case "best_effort":
		_ = syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
		return nil
	case "strict":
		if err := syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE); err != nil {
			return fmt.Errorf("failed to lock process memory (--mlock=strict): %w", err)
		}
		r.StepOK("Memory locked", "mlockall active (--mlock=strict)")
		return nil
	default:
		return fmt.Errorf("invalid --mlock mode %q", mode)
	}
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
