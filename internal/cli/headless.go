package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"neo-tsh/internal/fido2"
	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

func runHeadlessApprover(ctx context.Context, opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}

	action := strings.ToLower(strings.TrimSpace(opts.HeadlessAction))
	reqID := strings.TrimSpace(opts.HeadlessRequestID)
	if (action != "approve" && action != "deny") || reqID == "" {
		return fmt.Errorf("usage: neo-login headless <approve|deny> [<flags>] <request-id>")
	}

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
		return fmt.Errorf("headless %s requires an active authenticated local session (run 'neo-login login' first): %w", action, err)
	}

	proxyAddr, err := protocol.ParseProxyAddress(sess.Profile.WebProxyAddr)
	if err != nil {
		return err
	}

	debugf := func(format string, args ...any) {
		if opts.Debug {
			fmt.Fprintf(r.Err, "  %s %s\n", r.Dim("[debug]"), r.Dim(fmt.Sprintf(format, args...)))
		}
	}

	fmt.Fprintln(r.Err)
	fmt.Fprintf(r.Err, "%s %s  %s\n", r.Accent(r.GlyphBrand()), r.Bold("neo-login headless "+action), r.Dim(proxyAddr.WebAddr))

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

	fetchSpin := r.StartSpinner(fmt.Sprintf("Fetching headless request %s...", reqID))
	ha, err := grpcClient.GetHeadlessAuthentication(ctx, reqID)
	if err != nil {
		fetchSpin.Fail("Request lookup failed", reqID)
		return err
	}
	fetchSpin.Succeed("Found headless request", ha.ID)

	if ha.State != protocol.HeadlessStatePending {
		return fmt.Errorf("cannot %s headless request %s: current state is %s (must be PENDING)", action, ha.ID, ha.State)
	}

	// Spec §3.6 & 02-capabilities §3: ALWAYS display request ID, client IP, and warning.
	rows := []ui.KV{
		{Key: "Request ID", Value: r.Bold(ha.ID)},
		{Key: "User", Value: r.Bold(ha.User)},
		{Key: "Client IP", Value: r.YellowBold(ha.ClientIPAddress)},
		{Key: "State", Value: r.Cyan(ha.State.String())},
	}
	if !ha.Expires.IsZero() {
		remSec := int64(time.Until(ha.Expires).Seconds())
		rows = append(rows, ui.KV{Key: "Expires in", Value: ui.FormatDurationHuman(remSec)})
	}
	rows = append(rows, ui.KV{}, ui.KV{
		Value: r.Yellow("Warning: Only approve if you initiated this login from the IP address above."),
	})

	fmt.Fprintln(r.Err)
	r.RenderBox(r.Err, "Pending Headless Login", r.YellowBold, r.Border, r.RenderKVLines(rows))
	fmt.Fprintln(r.Err)

	if action == "deny" {
		spin := r.StartSpinner("Denying headless request...")
		if err := grpcClient.UpdateHeadlessAuthenticationState(ctx, ha.ID, protocol.HeadlessStateDenied, nil); err != nil {
			spin.Fail("Deny failed", "")
			return err
		}
		spin.Succeed("Headless request denied", ha.ID)
		return nil
	}

	// Approve: require explicit confirmation (never auto-approve) + fresh WebAuthn scope-3 challenge.
	confirm, err := r.PromptText("Approve this headless login? (yes/no)", "no")
	if err != nil {
		return err
	}
	if !strings.EqualFold(confirm, "y") && !strings.EqualFold(confirm, "yes") {
		r.StepInfo("Cancelled", "headless request was not approved")
		return nil
	}

	chSpin := r.StartSpinner("Requesting fresh WebAuthn approval challenge...")
	waChallenge, err := grpcClient.CreateHeadlessAuthenticateChallenge(ctx)
	if err != nil {
		chSpin.Fail("Challenge failed", "")
		return err
	}
	chSpin.Stop()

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
		ExpectedRPID: waChallenge.PublicKey.RPID,
		Passwordless: false,
		Challenge:    waChallenge,
		OnDeviceReady: func(deviceName string) {
			r.StepInfo("Security key detected", deviceName)
		},
		OnTouchPrompt: func(deviceName string) {
			stopTouch()
			touchSpin = r.StartSpinner(fmt.Sprintf("Tap your security key (%s) to approve...", deviceName))
		},
		PromptPIN: func(deviceName string, retries int) (string, error) {
			stopTouch()
			return r.PromptPIN(deviceName, retries)
		},
		SelectAccount: func(accounts []fido2.AssertionResult) (int, error) {
			stopTouch()
			choices := make([]ui.AccountChoice, 0, len(accounts))
			for _, a := range accounts {
				choices = append(choices, ui.AccountChoice{Name: a.UserName, DisplayName: a.UserDisplayName})
			}
			return r.PromptAccountSelect(choices)
		},
	})
	stopTouch()
	if err != nil {
		return err
	}

	apSpin := r.StartSpinner("Submitting headless approval...")
	if err := grpcClient.UpdateHeadlessAuthenticationState(ctx, ha.ID, protocol.HeadlessStateApproved, assertion); err != nil {
		apSpin.Fail("Approval failed", "")
		return err
	}
	apSpin.Succeed("Headless request approved", fmt.Sprintf("%s (1m MFA-verified certs issued to %s)", ha.ID, ha.ClientIPAddress))
	return nil
}
