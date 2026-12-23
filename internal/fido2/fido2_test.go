package fido2

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
)

func TestCBORCanonicalRoundTrip(t *testing.T) {
	// Include COSE negative integer keys (-1, -2, -3), positive ints, bytes, strings, bools, nested map.
	in := []cborMapEntry{
		{Key: 3, Val: -25},
		{Key: 1, Val: 2},
		{Key: -2, Val: []byte{0xAA, 0xBB, 0xCC}},
		{Key: -1, Val: 1},
		{Key: "up", Val: true},
		{Key: "rp", Val: "localhost"},
	}
	encoded, err := cborEncode(in)
	if err != nil {
		t.Fatalf("cborEncode failed: %v", err)
	}
	decoded, err := cborDecode(encoded)
	if err != nil {
		t.Fatalf("cborDecode failed: %v", err)
	}
	m, ok := cborAsMap(decoded)
	if !ok {
		t.Fatalf("expected map, got %T", decoded)
	}
	if v, ok := cborGetInt(m, int64(3)); !ok || v != -25 {
		t.Fatalf("key 3 = %v (%v), want -25", v, ok)
	}
	if b, ok := cborGetBytes(m, int64(-2)); !ok || !bytes.Equal(b, []byte{0xAA, 0xBB, 0xCC}) {
		t.Fatalf("key -2 = %x (%v)", b, ok)
	}
	if b, ok := cborGetBool(m, "up"); !ok || !b {
		t.Fatalf("key up = %v (%v)", b, ok)
	}
	if s, ok := cborGetString(m, "rp"); !ok || s != "localhost" {
		t.Fatalf("key rp = %q (%v)", s, ok)
	}
}

func TestIsFIDOReportDescriptor(t *testing.T) {
	// Standard FIDO Alliance U2F/CTAP2 HID report descriptor (Usage Page 0xF1D0, Usage 0x01).
	fidoDesc := []byte{
		0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
		0x09, 0x01, // Usage (CTAP/U2F 0x01)
		0xA1, 0x01, // Collection (Application)
		0x09, 0x20, // Input Report Data
		0xC0, // End Collection
	}
	if !isFIDOReportDescriptor(fidoDesc) {
		t.Fatal("expected FIDO report descriptor to match")
	}

	// Standard USB keyboard descriptor (Usage Page 0x01 Generic Desktop, Usage 0x06 Keyboard).
	kbdDesc := []byte{
		0x05, 0x01, // Usage Page (Generic Desktop)
		0x09, 0x06, // Usage (Keyboard)
		0xA1, 0x01,
		0xC0,
	}
	if isFIDOReportDescriptor(kbdDesc) {
		t.Fatal("expected keyboard report descriptor NOT to match FIDO")
	}
}

func TestPinProtocolV1AndV2Crypto(t *testing.T) {
	ecdhZ := bytes.Repeat([]byte{0x42}, 32)
	pinHash16 := bytes.Repeat([]byte{0x11}, 16)

	for _, proto := range []int{1, 2} {
		ct, err := pinProtocolEncrypt(proto, ecdhZ, pinHash16)
		if err != nil {
			t.Fatalf("proto %d encrypt: %v", proto, err)
		}
		pt, err := pinProtocolDecrypt(proto, ecdhZ, ct)
		if err != nil {
			t.Fatalf("proto %d decrypt: %v", proto, err)
		}
		if !bytes.Equal(pt, pinHash16) {
			t.Fatalf("proto %d round-trip mismatch: got %x want %x", proto, pt, pinHash16)
		}
		mac := pinProtocolAuthenticate(proto, pinHash16, []byte("client-data-hash"))
		wantLen := 32
		if proto == 1 {
			wantLen = 16
		}
		if len(mac) != wantLen {
			t.Fatalf("proto %d mac len = %d, want %d", proto, len(mac), wantLen)
		}
	}
}

type pipeRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRWC) Close() error                { _ = p.r.Close(); return p.w.Close() }

func TestCTAPHIDFramingKeepaliveAndMultiPacket(t *testing.T) {
	c2dR, c2dW := io.Pipe()
	d2cR, d2cW := io.Pipe()

	clientEnd := &pipeRWC{r: d2cR, w: c2dW}
	deviceEnd := &pipeRWC{r: c2dR, w: d2cW}
	defer clientEnd.Close()
	defer deviceEnd.Close()

	// Simulated FIDO2 authenticator handling INIT + multi-packet CBOR + KEEPALIVE(UP_NEEDED).
	go func() {
		devCh := &hidChannel{rw: deviceEnd, cid: ctaphidBroadcast}
		// 1. Handle CTAPHID_INIT
		_, cmd, payload, err := devCh.readMessage(context.Background(), nil)
		if err != nil || cmd != ctaphidCmdInit || len(payload) != 8 {
			return
		}
		initResp := make([]byte, 17)
		copy(initResp[:8], payload)
		binary.BigEndian.PutUint32(initResp[8:12], 0x11223344)
		initResp[12] = 2 // protocol version
		initResp[16] = ctaphidCapCBOR
		_ = devCh.writeMessage(ctaphidBroadcast, ctaphidCmdInit, initResp)

		// 2. Handle CTAPHID_CBOR (>57 bytes to exercise continuation packets!)
		devCh.cid = 0x11223344
		_, cmd, reqPayload, err := devCh.readMessage(context.Background(), nil)
		if err != nil || cmd != ctaphidCmdCBOR {
			return
		}
		// Send KEEPALIVE UP_NEEDED first
		_ = devCh.writeMessage(0x11223344, ctaphidCmdKeepalive, []byte{ctaphidKeepaliveUPNeeded})
		// Echo back CTAP OK + 120-byte response payload (multi-packet!)
		resp := append([]byte{ctapErrOK}, bytes.Repeat([]byte{0xAB}, 120)...)
		_ = devCh.writeMessage(0x11223344, ctaphidCmdCBOR, resp)
		_ = reqPayload
	}()

	ch, err := newHIDChannel(DeviceInfo{ProductName: "MockKey"}, clientEnd)
	if err != nil {
		t.Fatalf("newHIDChannel: %v", err)
	}
	if !ch.supportsCBOR() || ch.cid != 0x11223344 {
		t.Fatalf("unexpected channel state: cid=0x%x cap=0x%x", ch.cid, ch.capabilities)
	}

	touched := false
	status, body, err := ch.cborExchange(context.Background(), ctapCmdGetInfo, bytes.Repeat([]byte{0x01}, 90), func() {
		touched = true
	})
	if err != nil {
		t.Fatalf("cborExchange: %v", err)
	}
	if !touched {
		t.Fatal("expected KEEPALIVE UP_NEEDED callback to fire")
	}
	if status != ctapErrOK || len(body) != 120 {
		t.Fatalf("unexpected response status=0x%02x len=%d", status, len(body))
	}
}
