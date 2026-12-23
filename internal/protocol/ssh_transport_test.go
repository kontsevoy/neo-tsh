package protocol

import (
	"bytes"
	"testing"
)

func TestProxySSHProtoAndGRPCFraming(t *testing.T) {
	// Dial target encoding
	dialBytes := encodeProxySSHDialTarget("harness-node:0", "local.teleport.test")
	fields, err := decodePBFields(dialBytes)
	if err != nil || len(fields) != 1 || fields[0].Num != 1 {
		t.Fatalf("unexpected dial_target fields: %+v err=%v", fields, err)
	}
	tfields, err := decodePBFields(fields[0].Bytes)
	if err != nil || len(tfields) != 2 || string(tfields[0].Bytes) != "harness-node:0" || string(tfields[1].Bytes) != "local.teleport.test" {
		t.Fatalf("unexpected TargetHost fields: %+v err=%v", tfields, err)
	}

	// Response decoding (ClusterDetails + ssh Frame + agent Frame)
	var det pbEncoder
	det.appendBool(1, true)
	var sshF pbEncoder
	sshF.appendBytes(1, []byte("SSH-2.0-Teleport\r\n"))
	var agF pbEncoder
	agF.appendBytes(1, []byte{0x01, 0x02})

	var resp pbEncoder
	resp.appendMessage(1, det.buf)
	resp.appendMessage(2, sshF.buf)
	resp.appendMessage(3, agF.buf)

	fips, sshData, agentData := decodeProxySSHResponse(resp.buf)
	if !fips || string(sshData) != "SSH-2.0-Teleport\r\n" || !bytes.Equal(agentData, []byte{0x01, 0x02}) {
		t.Fatalf("decodeProxySSHResponse mismatch: fips=%v ssh=%q agent=%x", fips, sshData, agentData)
	}

	// gRPC 5-byte length-prefixed frame round-trip
	var wire bytes.Buffer
	want := encodeProxySSHFrame(2, []byte("hello-ssh-stream"))
	if err := writeGRPCFrame(&wire, want); err != nil {
		t.Fatal(err)
	}
	got, err := readGRPCFrame(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("gRPC frame mismatch: got %x want %x", got, want)
	}
}
