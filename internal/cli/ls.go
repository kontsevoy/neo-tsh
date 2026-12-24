package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"neo-tsh/internal/protocol"
	"neo-tsh/internal/store"
	"neo-tsh/internal/ui"
)

type lsClusterResult struct {
	Cluster   string
	ProxyAddr string
	Nodes     []protocol.NodeInfo
}

func runLS(ctx context.Context, opts *Options, r *ui.Renderer) error {
	if err := ValidateUnsupportedV1Flags(opts); err != nil {
		return err
	}

	labels, err := parseLabelsArg(opts.LSLabels)
	if err != nil {
		return err
	}
	keywords := parseSearchKeywords(opts.LSSearch)

	format := strings.ToLower(strings.TrimSpace(opts.LSFormat))
	if format == "" {
		format = "text"
	}

	debugf := func(format string, args ...any) {
		if opts.Debug {
			fmt.Fprintf(r.Err, "  %s %s\n", r.Dim("[debug]"), r.Dim(fmt.Sprintf(format, args...)))
		}
	}

	st, err := store.Open("")
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	var sessions []*store.ActiveSession

	if opts.LSAll {
		names, err := st.ListProfiles()
		if err != nil {
			return err
		}
		for _, n := range names {
			if sess, loadErr := st.LoadSession(n, now); loadErr == nil {
				sessions = append(sessions, sess)
			}
		}
		if len(sessions) == 0 {
			return fmt.Errorf("no valid Teleport sessions found (run 'neo-tsh login' first)")
		}
	} else {
		var proxyHost string
		if strings.TrimSpace(opts.Proxy) != "" {
			p, err := protocol.ParseProxyAddress(opts.Proxy)
			if err != nil {
				return err
			}
			proxyHost = p.Host
		}
		sess, err := st.LoadSession(proxyHost, now)
		if err != nil {
			return fmt.Errorf("no valid Teleport session found (run 'neo-tsh login' first): %w", err)
		}
		sessions = []*store.ActiveSession{sess}
	}

	var spin *ui.Spinner
	if format == "text" && r.IsTTYErr {
		spin = r.StartSpinner("Discovering SSH nodes...")
	}

	var results []lsClusterResult
	var flatNodes []protocol.NodeInfo

	for _, sess := range sessions {
		proxyAddr, err := protocol.ParseProxyAddress(sess.Profile.WebProxyAddr)
		if err != nil {
			if spin != nil {
				spin.Stop()
			}
			return err
		}

		targetCluster := opts.Cluster
		if targetCluster == "" {
			targetCluster = sess.Profile.Cluster
		}
		if targetCluster == "" {
			targetCluster = sess.X509.TeleportCluster
		}

		grpcClient, err := protocol.NewAuthGRPCClient(protocol.AuthGRPCConfig{
			ProxyWebAddr: proxyAddr.WebAddr,
			ClusterName:  targetCluster,
			ClientCert:   sess.ClientCert,
			HostCAPEMs:   sess.HostCAs,
			Debugf:       debugf,
		})
		if err != nil {
			if spin != nil {
				spin.Stop()
			}
			return err
		}

		nodes, err := grpcClient.ListNodes(ctx, protocol.ListNodesOptions{
			Labels:              labels,
			SearchKeywords:      keywords,
			PredicateExpression: opts.LSQuery,
			IncludeLogins:       true,
		})
		if err != nil {
			if spin != nil {
				spin.Fail("Node discovery failed", targetCluster)
			}
			return err
		}

		results = append(results, lsClusterResult{
			Cluster:   targetCluster,
			ProxyAddr: proxyAddr.WebAddr,
			Nodes:     nodes,
		})
		flatNodes = append(flatNodes, nodes...)
	}
	if spin != nil {
		spin.Stop()
	}

	switch format {
	case "names":
		for _, n := range flatNodes {
			fmt.Fprintln(r.Out, n.Hostname)
		}
		return nil

	case "json":
		if flatNodes == nil {
			flatNodes = []protocol.NodeInfo{}
		}
		b, err := json.MarshalIndent(flatNodes, "", "  ")
		if err != nil {
			return err
		}
		_, _ = r.Out.Write(append(b, '\n'))
		return nil

	case "yaml":
		if flatNodes == nil {
			flatNodes = []protocol.NodeInfo{}
		}
		b, err := yaml.Marshal(flatNodes)
		if err != nil {
			return err
		}
		_, _ = r.Out.Write(b)
		return nil

	default: // "text"
		filterSummary := buildFilterSummary(opts.LSLabels, opts.LSSearch, opts.LSQuery)
		for idx, res := range results {
			if idx > 0 {
				fmt.Fprintln(r.Out)
			}
			renderClusterNodes(r, res, opts.Verbose, filterSummary)
		}
		if r.IsTTYOut && len(flatNodes) > 0 {
			exampleNode := flatNodes[0].Hostname
			exampleLogin := "<login>"
			if vis := protocol.VisiblePrincipals(flatNodes[0].Logins); len(vis) > 0 {
				exampleLogin = vis[0]
			}
			fmt.Fprintf(r.Out, "  %s %s\n\n",
				r.TipBold("Tip:"),
				r.Dim(fmt.Sprintf("Connect with 'neo-tsh ssh %s@%s'", exampleLogin, exampleNode)),
			)
		}
		return nil
	}
}

func renderClusterNodes(r *ui.Renderer, res lsClusterResult, verbose bool, filterSummary string) {
	countLabel := fmt.Sprintf("%d node%s", len(res.Nodes), pluralS(len(res.Nodes)))

	fmt.Fprintln(r.Out)
	header := fmt.Sprintf("%s %s  %s",
		r.PrimaryBold(r.GlyphBrand()),
		r.Bold(res.Cluster),
		r.Primary(countLabel),
	)
	if filterSummary != "" {
		header += "  " + r.Tip("("+filterSummary+")")
	}
	fmt.Fprintln(r.Out, header)

	if len(res.Nodes) == 0 {
		var lines []string
		if filterSummary != "" {
			lines = append(lines, "No SSH nodes matched your filter ("+filterSummary+").")
			lines = append(lines, "", r.TipBold("Hint:")+" "+r.Dim("Broaden or remove label/--search/--query filters and try again."))
		} else {
			lines = append(lines, "No SSH nodes are currently visible in "+res.Cluster+".")
			lines = append(lines, "", r.TipBold("Hint:")+" "+r.Dim("Ensure nodes are online and your Teleport roles grant node access (or request access via 'neo-tsh login --request-roles=...')."))
		}
		r.RenderBox(r.Out, "No nodes found", r.TipBold, r.Border, lines)
		fmt.Fprintln(r.Out)
		return
	}

	if verbose {
		innerW := r.Width - 4
		if innerW < 60 {
			innerW = 60
		}
		var lines []string
		for idx, n := range res.Nodes {
			if idx > 0 {
				lines = append(lines, "")
			}
			// Line 1: Hostname  ·  Address/Tunnel  ·  Logins
			headerParts := []string{formatNodeNameCell(r, n), formatNodeAddrCell(r, n)}
			if logins := protocol.VisiblePrincipals(n.Logins); len(logins) > 0 {
				headerParts = append(headerParts, r.Success(strings.Join(logins, ", ")))
			}
			lines = append(lines, strings.Join(headerParts, "  "+r.Dim(r.GlyphDot())+" "))

			// Line 2: Copy-pasteable UUID + agent version
			metaParts := []string{r.Dim("id=") + r.Dim(n.UUID)}
			if n.Version != "" {
				metaParts = append(metaParts, r.Dim("v"+strings.TrimPrefix(n.Version, "v")))
			}
			lines = append(lines, "  "+strings.Join(metaParts, "  "+r.Dim(r.GlyphDot())+" "))

			// Line 3+: Clean wrapped labels (verbose includes teleport.{dev,hidden,internal}/ labels grouped last)
			if merged := n.AllLabels(); len(merged) > 0 {
				for _, l := range formatLabelsWrapped(r, merged, innerW-4, true) {
					lines = append(lines, "  "+l)
				}
			}
		}
		r.RenderBox(r.Out, "Nodes (verbose)", r.Dim, r.Border, lines)
		fmt.Fprintln(r.Out)
		return
	}

	// Default clean scannable view: NODE | ADDRESS | LABELS
	cols := []ui.TableColumn{
		{Title: "Node", MinWidth: 12},
		{Title: "Address", MinWidth: 14},
		{Title: "Labels", MinWidth: 20, Flex: true},
	}

	// Compute max natural width of Node + Address to give Labels clean word-boundary wrapping.
	maxNode, maxAddr := 12, 14
	for _, n := range res.Nodes {
		if w := ui.VisibleWidth(formatNodeNameCell(r, n)); w > maxNode {
			maxNode = w
		}
		if w := ui.VisibleWidth(formatNodeAddrCell(r, n)); w > maxAddr {
			maxAddr = w
		}
	}
	labelWrapWidth := r.Width - maxNode - maxAddr - 10
	if labelWrapWidth < 22 {
		labelWrapWidth = 22
	}

	rows := make([][][]string, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		rows = append(rows, [][]string{
			{formatNodeNameCell(r, n)},
			{formatNodeAddrCell(r, n)},
			formatLabelsWrapped(r, n.AllLabels(), labelWrapWidth, false),
		})
	}
	r.RenderTable(r.Out, cols, rows)
	fmt.Fprintln(r.Out)
}

func formatNodeNameCell(r *ui.Renderer, n protocol.NodeInfo) string {
	name := r.PrimaryBold(n.Hostname)
	if n.RequiresRequest {
		name += " " + r.Warning(r.GlyphWarn()+" request")
	}
	return name
}

func formatNodeAddrCell(r *ui.Renderer, n protocol.NodeInfo) string {
	tunnelGlyph := "⟵ tunnel"
	if !r.UTF8 {
		tunnelGlyph = "<- tunnel"
	}
	if n.Addr != "" {
		if n.UseTunnel {
			return n.Addr + " " + r.Dim(r.GlyphDot()+" tunnel")
		}
		return n.Addr
	}
	if n.UseTunnel {
		return r.Success(tunnelGlyph)
	}
	if len(n.PublicAddrs) > 0 {
		return n.PublicAddrs[0]
	}
	return r.Dim("—")
}

func isTeleportInternalLabel(key string) bool {
	return strings.HasPrefix(key, "teleport.dev/") ||
		strings.HasPrefix(key, "teleport.hidden/") ||
		strings.HasPrefix(key, "teleport.internal/")
}

// formatLabelsWrapped filters and sorts labels matching official tsh FormatLabels:
//   1. Plain user labels (no '/'), sorted alphabetically
//   2. Other namespaced labels (contain '/'), sorted alphabetically
//   3. teleport.{dev,hidden,internal}/ labels (included only when verbose == true)
// Packs labels across clean continuation lines without ever splitting mid-label.
func formatLabelsWrapped(r *ui.Renderer, labels map[string]string, maxWidth int, verbose bool) []string {
	var plainKeys, namespacedKeys, internalKeys []string
	for k := range labels {
		if isTeleportInternalLabel(k) {
			if verbose {
				internalKeys = append(internalKeys, k)
			}
			continue
		}
		if strings.Contains(k, "/") {
			namespacedKeys = append(namespacedKeys, k)
			continue
		}
		plainKeys = append(plainKeys, k)
	}
	sort.Strings(plainKeys)
	sort.Strings(namespacedKeys)
	sort.Strings(internalKeys)

	ordered := make([]string, 0, len(plainKeys)+len(namespacedKeys)+len(internalKeys))
	ordered = append(ordered, plainKeys...)
	ordered = append(ordered, namespacedKeys...)
	ordered = append(ordered, internalKeys...)

	if len(ordered) == 0 {
		return []string{r.Dim("—")}
	}

	var lines []string
	var curLine strings.Builder
	curWidth := 0

	for _, k := range ordered {
		v := labels[k]
		plainLen := len(k) + 1 + len(v)
		styled := r.Dim(k+"=") + v
		if isTeleportInternalLabel(k) {
			styled = r.Comment(k + "=" + v)
		}

		if curWidth == 0 {
			curLine.WriteString(styled)
			curWidth = plainLen
			continue
		}
		// Separate label pills cleanly with two spaces for effortless scanning.
		if curWidth+2+plainLen <= maxWidth {
			curLine.WriteString("  ")
			curLine.WriteString(styled)
			curWidth += 2 + plainLen
		} else {
			lines = append(lines, curLine.String())
			curLine.Reset()
			curLine.WriteString(styled)
			curWidth = plainLen
		}
	}
	if curLine.Len() > 0 {
		lines = append(lines, curLine.String())
	}
	return lines
}

func parseLabelsArg(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid label filter %q (expected key=value, e.g. env=prod)", pair)
		}
		out[strings.TrimSpace(pair[:eq])] = strings.TrimSpace(pair[eq+1:])
	}
	return out, nil
}

// parseSearchKeywords splits comma-separated search keywords while respecting quoted phrases
// (e.g. `foo,"some phrase",bar`).
func parseSearchKeywords(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	inQuote := false
	var quoteChar byte

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuote {
			if c == quoteChar {
				inQuote = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = true
			quoteChar = c
		case ',':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

func buildFilterSummary(labels, search, query string) string {
	var parts []string
	if strings.TrimSpace(labels) != "" {
		parts = append(parts, "labels: "+strings.TrimSpace(labels))
	}
	if strings.TrimSpace(search) != "" {
		parts = append(parts, "search: "+strings.TrimSpace(search))
	}
	if strings.TrimSpace(query) != "" {
		parts = append(parts, "query: "+strings.TrimSpace(query))
	}
	return strings.Join(parts, " · ")
}
