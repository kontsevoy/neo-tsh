package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"neo-tsh/internal/fido2"
	"neo-tsh/internal/protocol"
	"neo-tsh/internal/ui"
)

// Run executes the neo-login CLI with the provided args and stdio, returning an exit code.
func Run(args []string, in *os.File, out, errOut io.Writer) int {
	r := ui.NewRenderer(in, out, errOut)

	opts, err := ParseArgs(args)
	if err != nil {
		r.RenderError("Invalid arguments", err.Error(), "Run 'neo-tsh --help' or 'neo-tsh <command> --help' to inspect valid flags.")
		return 2
	}

	if opts.ShowHelp {
		doc := BuildHelpDoc(opts.Command)
		r.RenderHelp(out, doc)
		return 0
	}

	if opts.Command == "version" {
		fmt.Fprintf(out, "%s %s  %s\n", r.Accent(r.GlyphBrand()), r.Bold("neo-tsh"), r.Pill("v"+Version))
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch opts.Command {
	case "login":
		err = runLogin(ctx, opts, r)
	case "logout":
		err = runLogout(opts, r)
	case "ssh":
		err = runSSH(ctx, opts, r)
	case "status":
		err = runStatus(opts, r)
	case "ls":
		err = runLS(ctx, opts, r)
	case "headless":
		err = runHeadlessApprover(ctx, opts, r)
	default:
		r.RenderHelp(out, BuildHelpDoc(""))
		return 0
	}

	if err != nil {
		var remoteExit *RemoteExitError
		if errors.As(err, &remoteExit) {
			return remoteExit.Code
		}
		if errors.Is(err, context.Canceled) {
			fmt.Fprintf(errOut, "\n  %s %s\n\n", r.YellowBold(r.GlyphWarn()), r.Dim("Cancelled."))
			return 130
		}
		presentError(r, err)
		return 1
	}
	return 0
}

func presentError(r *ui.Renderer, err error) {
	var unsup *UnsupportedError
	if errors.As(err, &unsup) {
		r.RenderError("Unsupported in v1", unsup.Reason, fmt.Sprintf("Feature requested: %s. Remove this flag or use supported v1 local/SSO authentication.", unsup.Feature))
		return
	}

	var permErr *fido2.PermissionError
	if errors.As(err, &permErr) {
		r.RenderError("Security key permission denied", permErr.Error(), "Add a Linux udev rule granting hidraw access (e.g. install libfido2/fido2 udev rules or add TAG+=\"uaccess\" for your key), or pass --mfa-mode=browser.")
		return
	}

	if errors.Is(err, fido2.ErrNoDevices) {
		r.RenderError("No FIDO2 security key detected", err.Error(), "Plug in your USB/NFC FIDO2 security key and try again, or pass --mfa-mode=browser to authenticate with a browser passkey.")
		return
	}

	if errors.Is(err, fido2.ErrPINBlocked) || errors.Is(err, fido2.ErrPINAuthBlocked) || errors.Is(err, fido2.ErrPINNotSet) {
		r.RenderError("Security key PIN error", err.Error(), "Check your FIDO2 PIN state (re-insert key for temporary blocks) or pass --mfa-mode=browser.")
		return
	}

	var apiErr *protocol.APIError
	if errors.As(err, &apiErr) {
		hint := ""
		switch apiErr.StatusCode {
		case 401, 403:
			if strings.Contains(strings.ToLower(apiErr.Message), "headless") {
				hint = "The headless login request was denied or rejected by the cluster. Initiate a fresh headless login with new ephemeral keys if needed."
			} else {
				hint = "Verify username, password, and MFA response (for TOTP, codes cannot be reused within the same 30s window; for WebAuthn, ensure the security key is registered)."
			}
		case 404:
			hint = "Confirm the --proxy address points to a Teleport Proxy web listener."
		case 429:
			hint = "Too many authentication attempts. Wait briefly before trying again."
		}
		r.RenderError(fmt.Sprintf("Authentication error (HTTP %d)", apiErr.StatusCode), apiErr.Message, hint)
		return
	}

	var grpcErr *protocol.GRPCError
	if errors.As(err, &grpcErr) {
		hint := ""
		if grpcErr.Code == 7 { // PermissionDenied
			hint = "Your current Teleport roles do not permit this action."
		}
		r.RenderError("Cluster RPC failed", grpcErr.Message, hint)
		return
	}

	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) {
		r.RenderError("TLS verification failed", err.Error(), "Install the cluster's web CA in your OS trust store, or pass --insecure for local/test clusters only.")
		return
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		r.RenderError("Network error", err.Error(), "Check that the Teleport Proxy is reachable at the given host and port.")
		return
	}

	msg := err.Error()
	hint := ""
	if strings.Contains(msg, "TLS routing enabled") {
		hint = "Configure auth_service.proxy_listener_mode: multiplex on your Teleport cluster; legacy separate-port clusters are not supported in v1."
	}
	r.RenderError("Command failed", msg, hint)
}
