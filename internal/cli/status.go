package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

type statusOutput struct {
	Active   *statusProfile  `json:"active,omitempty" yaml:"active,omitempty"`
	Profiles []statusProfile `json:"profiles,omitempty" yaml:"profiles,omitempty"`
}

type statusProfile struct {
	ProfileURL     string    `json:"profile_url" yaml:"profile_url"`
	ProxyAddr      string    `json:"proxy_addr" yaml:"proxy_addr"`
	Username       string    `json:"username" yaml:"username"`
	Cluster        string    `json:"cluster" yaml:"cluster"`
	Roles          []string  `json:"roles,omitempty" yaml:"roles,omitempty"`
	Logins         []string  `json:"logins,omitempty" yaml:"logins,omitempty"`
	AuthConnector  string    `json:"auth_connector,omitempty" yaml:"auth_connector,omitempty"`
	ValidUntil     time.Time `json:"valid_until,omitempty" yaml:"valid_until,omitempty"`
	Valid          bool      `json:"valid" yaml:"valid"`
	Expired        bool      `json:"expired,omitempty" yaml:"expired,omitempty"`
	Active         bool      `json:"active" yaml:"active"`
	Extensions     []string  `json:"extensions,omitempty" yaml:"extensions,omitempty"`
	ActiveRequests []string  `json:"active_requests,omitempty" yaml:"active_requests,omitempty"`
	Error          string    `json:"error,omitempty" yaml:"error,omitempty"`
}

func runStatus(opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}

	st, err := store.Open("")
	if err != nil {
		return err
	}

	format := strings.ToLower(strings.TrimSpace(opts.StatusFormat))
	if format == "" {
		format = "text"
	}

	activeName, _ := st.CurrentProfileName()
	allNames, err := st.ListProfiles()
	if err != nil {
		return err
	}

	// Filter to --proxy if explicitly specified.
	var filterHost string
	if strings.TrimSpace(opts.Proxy) != "" {
		p, err := protocol.ParseProxyAddress(opts.Proxy)
		if err != nil {
			return err
		}
		filterHost = p.Host
	}

	// Order profiles with the active profile first.
	var ordered []string
	if filterHost != "" {
		for _, n := range allNames {
			if n == filterHost {
				ordered = append(ordered, n)
			}
		}
	} else {
		if activeName != "" {
			for _, n := range allNames {
				if n == activeName {
					ordered = append(ordered, n)
					break
				}
			}
		}
		for _, n := range allNames {
			if n != activeName {
				ordered = append(ordered, n)
			}
		}
	}

	now := time.Now().UTC()
	var inspections []*store.ProfileInspection
	for _, name := range ordered {
		inspections = append(inspections, st.InspectProfile(name, activeName, now))
	}

	// Structured JSON / YAML output modes.
	if format == "json" || format == "yaml" {
		out := buildStructuredStatus(inspections, opts.Verbose)
		var encoded []byte
		if format == "json" {
			encoded, err = json.MarshalIndent(out, "", "  ")
			if err == nil {
				encoded = append(encoded, '\n')
			}
		} else {
			encoded, err = yaml.Marshal(out)
		}
		if err != nil {
			return err
		}
		_, _ = r.Out.Write(encoded)

		if len(inspections) == 0 || !hasValidPrimary(inspections) {
			return &RemoteExitError{Code: 1}
		}
		return nil
	}

	// Human-friendly text card output.
	if len(inspections) == 0 {
		msg := "Not logged in to any Teleport cluster."
		if filterHost != "" {
			msg = fmt.Sprintf("No stored profile found for proxy %q.", filterHost)
		}
		fmt.Fprintln(r.Out)
		r.RenderBox(r.Out, "Not logged in", r.TipBold, r.Border, []string{
			msg,
			"",
			r.TipBold("Hint:") + " " + r.Dim("Run 'neo-tsh login --proxy=<host>' to authenticate."),
			r.Dim("Store: " + st.HomeDir),
		})
		fmt.Fprintln(r.Out)
		return &RemoteExitError{Code: 1}
	}

	for _, ins := range inspections {
		renderStatusInspection(r, ins, opts.Verbose)
	}

	if !hasValidPrimary(inspections) {
		return &RemoteExitError{Code: 1}
	}
	return nil
}

func hasValidPrimary(inspections []*store.ProfileInspection) bool {
	if len(inspections) == 0 {
		return false
	}
	for _, ins := range inspections {
		if ins.Active {
			return ins.Valid
		}
	}
	return inspections[0].Valid
}

func renderStatusInspection(r *ui.Renderer, ins *store.ProfileInspection, verbose bool) {
	if ins.Valid && ins.Profile != nil {
		var activeReqs []string
		if ins.X509 != nil {
			activeReqs = ins.X509.ActiveRequests
		}
		renderSessionSummary(r, sessionSummary{
			ProxyAddr:      ins.Profile.WebProxyAddr,
			Cluster:        ins.Profile.Cluster,
			Username:       ins.Profile.Username,
			AuthConnector:  ins.Profile.AuthConnector,
			X509:           ins.X509,
			SSH:            ins.SSH,
			Paths:          ins.Paths,
			ActiveRequests: activeReqs,
			Verbose:        verbose,
			Reused:         ins.Active,
			Inactive:       !ins.Active,
		})
		return
	}

	// Expired or invalid profile card (fail-closed, informative).
	var rows []ui.KV
	proxyVal := ins.ProxyHost
	if ins.Profile != nil && ins.Profile.WebProxyAddr != "" {
		proxyVal = ins.Profile.WebProxyAddr
	}
	rows = append(rows, ui.KV{Key: "Proxy", Value: r.Primary(proxyVal)})
	if ins.Profile != nil && ins.Profile.Cluster != "" {
		rows = append(rows, ui.KV{Key: "Cluster", Value: r.Bold(ins.Profile.Cluster)})
	}
	if ins.Profile != nil && ins.Profile.Username != "" {
		rows = append(rows, ui.KV{Key: "User", Value: r.Bold(ins.Profile.Username)})
	}
	if ins.X509 != nil && !ins.X509.NotAfter.IsZero() {
		expStr := ins.X509.NotAfter.Local().Format("Jan 02 15:04 MST")
		rows = append(rows, ui.KV{Key: "Valid until", Value: expStr + "  " + r.Error("(EXPIRED)")})
	} else if ins.Err != nil {
		rows = append(rows, ui.KV{Key: "Status", Value: r.Error(ins.Err.Error())})
	}
	if ins.Paths != nil {
		rows = append(rows, ui.KV{Key: "Profile", Value: r.Dim(ins.Paths.ProfileYAML)})
	}
	rows = append(rows, ui.KV{}, ui.KV{
		Value: r.TipBold("Hint:") + " " + r.Dim("Run 'neo-tsh login --force' to re-authenticate."),
	})

	title := r.GlyphWarn() + " Session expired"
	titleColor := r.TipBold
	borderColor := r.Border
	if !ins.Expired {
		title = r.GlyphErr() + " Session invalid"
		titleColor = r.ErrorBold
		borderColor = r.Error
	}
	if !ins.Active {
		title += " (inactive)"
	}

	fmt.Fprintln(r.Out)
	r.RenderBox(r.Out, title, titleColor, borderColor, r.RenderKVLines(rows))
	fmt.Fprintln(r.Out)
}

func buildStructuredStatus(inspections []*store.ProfileInspection, verbose bool) statusOutput {
	out := statusOutput{}
	for _, ins := range inspections {
		sp := statusProfile{
			ProxyAddr: ins.ProxyHost,
			Valid:     ins.Valid,
			Expired:   ins.Expired,
			Active:    ins.Active,
		}
		if ins.Profile != nil {
			if ins.Profile.WebProxyAddr != "" {
				sp.ProxyAddr = ins.Profile.WebProxyAddr
			}
			sp.Username = ins.Profile.Username
			sp.Cluster = ins.Profile.Cluster
			sp.AuthConnector = ins.Profile.AuthConnector
		}
		sp.ProfileURL = "https://" + sp.ProxyAddr

		if ins.X509 != nil {
			sp.Roles = ins.X509.Roles
			sp.ValidUntil = ins.X509.NotAfter
			sp.ActiveRequests = ins.X509.ActiveRequests
			if sp.Cluster == "" {
				sp.Cluster = ins.X509.TeleportCluster
			}
		}
		if ins.SSH != nil {
			principals := ins.SSH.ValidPrincipals
			if !verbose {
				principals = protocol.VisiblePrincipals(principals)
			}
			sp.Logins = principals
			sp.Extensions = ins.SSH.Extensions
		} else if ins.X509 != nil {
			principals := ins.X509.Principals
			if !verbose {
				principals = protocol.VisiblePrincipals(principals)
			}
			sp.Logins = principals
		}
		if ins.Err != nil {
			sp.Error = ins.Err.Error()
		}

		if ins.Active && out.Active == nil {
			cp := sp
			out.Active = &cp
		} else {
			out.Profiles = append(out.Profiles, sp)
		}
	}
	return out
}
