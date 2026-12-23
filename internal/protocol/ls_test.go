package protocol

import "testing"

func TestDecodeListUnifiedNodesResponse(t *testing.T) {
	// Build a wire-compatible ListUnifiedResourcesResponse with one Node (ServerV2) + static & dynamic labels + Logins.
	var labelEntry pbEncoder
	labelEntry.appendString(1, "env")
	labelEntry.appendString(2, "test")

	var meta pbEncoder
	meta.appendString(1, "11111111-2222-3333-4444-555555555555")
	meta.appendMessage(5, labelEntry.buf)

	var cmdVal pbEncoder
	cmdVal.appendString(3, "linux-6.12")
	var cmdEntry pbEncoder
	cmdEntry.appendString(1, "kernel")
	cmdEntry.appendMessage(2, cmdVal.buf)

	var spec pbEncoder
	spec.appendString(1, "127.0.0.1:3022")
	spec.appendString(3, "harness-node")
	spec.appendMessage(4, cmdEntry.buf)
	spec.appendBool(6, true)
	spec.appendString(7, "18.11.16")

	var srv pbEncoder
	srv.appendString(1, "node")
	srv.appendString(3, "v2")
	srv.appendMessage(4, meta.buf)
	srv.appendMessage(5, spec.buf)

	var pr pbEncoder
	pr.appendMessage(3, srv.buf)
	pr.appendString(13, "root")
	pr.appendString(13, "alice")
	pr.appendBool(14, false)

	var resp pbEncoder
	resp.appendMessage(1, pr.buf)
	resp.appendString(2, "cursor-2")

	nodes, nextKey, err := decodeListUnifiedNodesResponse(resp.buf, "local.teleport.test")
	if err != nil {
		t.Fatalf("decodeListUnifiedNodesResponse: %v", err)
	}
	if nextKey != "cursor-2" || len(nodes) != 1 {
		t.Fatalf("got %d nodes nextKey=%q", len(nodes), nextKey)
	}
	n := nodes[0]
	if n.UUID != "11111111-2222-3333-4444-555555555555" || n.Hostname != "harness-node" ||
		n.Addr != "127.0.0.1:3022" || !n.UseTunnel || n.Version != "18.11.16" {
		t.Fatalf("unexpected node: %+v", n)
	}
	merged := n.AllLabels()
	if merged["env"] != "test" || merged["kernel"] != "linux-6.12" {
		t.Fatalf("unexpected merged labels: %+v", merged)
	}
	if len(n.Logins) != 2 || n.Logins[0] != "root" {
		t.Fatalf("unexpected logins: %v", n.Logins)
	}
}
