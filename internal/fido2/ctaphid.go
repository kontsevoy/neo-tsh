package fido2

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"
)

// CTAPHID protocol constants (FIDO CTAP 2.1 §11.2.9).
const (
	ctaphidPacketSize = 64
	ctaphidBroadcast  = 0xFFFFFFFF

	ctaphidCmdPing      = 0x80 | 0x01
	ctaphidCmdInit      = 0x80 | 0x06
	ctaphidCmdCBOR      = 0x80 | 0x10
	ctaphidCmdCancel    = 0x80 | 0x11
	ctaphidCmdError     = 0x80 | 0x3F
	ctaphidCmdKeepalive = 0x80 | 0x3B

	ctaphidKeepaliveProcessing = 0x01
	ctaphidKeepaliveUPNeeded   = 0x02

	ctaphidCapCBOR = 0x04
)

// hidChannel manages an open CTAPHID channel to a single FIDO2 security key.
type hidChannel struct {
	info         DeviceInfo
	rw           io.ReadWriteCloser
	cid          uint32
	capabilities byte
}

func openHIDChannel(info DeviceInfo) (*hidChannel, error) {
	f, err := os.OpenFile(info.Path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	ch, err := newHIDChannel(info, f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return ch, nil
}

func newHIDChannel(info DeviceInfo, rw io.ReadWriteCloser) (*hidChannel, error) {
	ch := &hidChannel{
		info: info,
		rw:   rw,
		cid:  ctaphidBroadcast,
	}
	if err := ch.init(); err != nil {
		return nil, err
	}
	return ch, nil
}

func (c *hidChannel) Close() error {
	if c.rw != nil {
		return c.rw.Close()
	}
	return nil
}

// init performs CTAPHID_INIT on the broadcast channel to allocate a private CID.
func (c *hidChannel) init() error {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	if err := c.writeMessage(ctaphidBroadcast, ctaphidCmdInit, nonce[:]); err != nil {
		return fmt.Errorf("CTAPHID_INIT write: %w", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cid, cmd, payload, err := c.readMessage(context.Background(), nil)
		if err != nil {
			return fmt.Errorf("CTAPHID_INIT read: %w", err)
		}
		if cid == ctaphidBroadcast && cmd == ctaphidCmdInit && len(payload) >= 17 && bytes.Equal(payload[:8], nonce[:]) {
			c.cid = binary.BigEndian.Uint32(payload[8:12])
			c.capabilities = payload[16]
			return nil
		}
	}
	return fmt.Errorf("CTAPHID_INIT timed out")
}

func (c *hidChannel) supportsCBOR() bool {
	return (c.capabilities & ctaphidCapCBOR) != 0
}

// sendCancel sends CTAPHID_CANCEL to abort an in-progress CTAP2 command (e.g., on Ctrl+C).
func (c *hidChannel) sendCancel() {
	_ = c.writeMessage(c.cid, ctaphidCmdCancel, nil)
}

// cborExchange sends a CTAP2 command byte + optional CBOR payload over CTAPHID_CBOR
// and returns the CTAP2 status byte and response CBOR payload.
func (c *hidChannel) cborExchange(ctx context.Context, ctapCmd byte, cborBody []byte, onTouch func()) (byte, []byte, error) {
	req := make([]byte, 1+len(cborBody))
	req[0] = ctapCmd
	copy(req[1:], cborBody)

	if err := c.writeMessage(c.cid, ctaphidCmdCBOR, req); err != nil {
		return 0, nil, err
	}

	// Watch context cancellation and send CTAPHID_CANCEL so the authenticator unblocks immediately.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			c.sendCancel()
		case <-done:
		}
	}()

	_, cmd, payload, err := c.readMessage(ctx, onTouch)
	if err != nil {
		return 0, nil, err
	}
	if cmd == ctaphidCmdError {
		code := byte(0)
		if len(payload) > 0 {
			code = payload[0]
		}
		return 0, nil, fmt.Errorf("CTAPHID transport error 0x%02x", code)
	}
	if cmd != ctaphidCmdCBOR || len(payload) == 0 {
		return 0, nil, fmt.Errorf("unexpected CTAPHID response cmd=0x%02x len=%d", cmd, len(payload))
	}
	return payload[0], payload[1:], nil
}

// writeMessage fragments payload into 64-byte CTAPHID initialization + continuation packets.
func (c *hidChannel) writeMessage(cid uint32, cmd byte, payload []byte) error {
	if len(payload) > 7609 {
		return fmt.Errorf("CTAPHID payload too large (%d bytes)", len(payload))
	}

	// Initialization packet: [CID(4)][CMD(1)][BCNT(2)][DATA(<=57)]
	var pkt [ctaphidPacketSize]byte
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))

	first := len(payload)
	if first > 57 {
		first = 57
	}
	copy(pkt[7:7+first], payload[:first])
	if err := writeFullPacket(c.rw, pkt[:]); err != nil {
		return err
	}

	// Continuation packets: [CID(4)][SEQ(1)][DATA(<=59)]
	off := first
	var seq byte
	for off < len(payload) {
		var cpkt [ctaphidPacketSize]byte
		binary.BigEndian.PutUint32(cpkt[0:4], cid)
		cpkt[4] = seq
		n := len(payload) - off
		if n > 59 {
			n = 59
		}
		copy(cpkt[5:5+n], payload[off:off+n])
		if err := writeFullPacket(c.rw, cpkt[:]); err != nil {
			return err
		}
		off += n
		seq++
	}
	return nil
}

func (c *hidChannel) readMessage(ctx context.Context, onTouch func()) (uint32, byte, []byte, error) {
	touchNotified := false
	for {
		if ctx.Err() != nil {
			return 0, 0, nil, ctx.Err()
		}

		pkt, err := readFullPacket(c.rw)
		if err != nil {
			if ctx.Err() != nil {
				return 0, 0, nil, ctx.Err()
			}
			return 0, 0, nil, err
		}

		cid := binary.BigEndian.Uint32(pkt[0:4])
		if c.cid != ctaphidBroadcast && cid != c.cid {
			// Ignore frames belonging to another channel.
			continue
		}
		cmd := pkt[4]
		if (cmd & 0x80) == 0 {
			// Stray continuation packet; skip until next init packet.
			continue
		}
		bcnt := int(binary.BigEndian.Uint16(pkt[5:7]))

		var buf bytes.Buffer
		first := bcnt
		if first > 57 {
			first = 57
		}
		buf.Write(pkt[7 : 7+first])

		var expectedSeq byte
		for buf.Len() < bcnt {
			cpkt, err := readFullPacket(c.rw)
			if err != nil {
				if ctx.Err() != nil {
					return 0, 0, nil, ctx.Err()
				}
				return 0, 0, nil, err
			}
			ccid := binary.BigEndian.Uint32(cpkt[0:4])
			if ccid != cid {
				continue
			}
			if cpkt[4] != expectedSeq {
				return 0, 0, nil, fmt.Errorf("out-of-order CTAPHID sequence: got %d, want %d", cpkt[4], expectedSeq)
			}
			rem := bcnt - buf.Len()
			if rem > 59 {
				rem = 59
			}
			buf.Write(cpkt[5 : 5+rem])
			expectedSeq++
		}

		if cmd == ctaphidCmdKeepalive {
			if buf.Len() > 0 && buf.Bytes()[0] == ctaphidKeepaliveUPNeeded && !touchNotified {
				touchNotified = true
				if onTouch != nil {
					onTouch()
				}
			}
			continue
		}

		return cid, cmd, buf.Bytes(), nil
	}
}

func writeFullPacket(w io.Writer, pkt []byte) error {
	// Linux hidraw expects 64 bytes (or 65 bytes with leading 0x00 report ID if device uses numbered reports;
	// standard FIDO HID devices do not use numbered reports, so 64-byte write with leading 0x00 or direct 64 works —
	// wait: Linux hidraw_write ALWAYS strips byte 0 as report ID 0x00!).
	// On Linux hidraw, writing 65 bytes prefixed with 0x00 sends a clean 64-byte HID report without dropping byte 0!
	if _, isFile := w.(*os.File); isFile {
		report := make([]byte, ctaphidPacketSize+1)
		report[0] = 0x00
		copy(report[1:], pkt)
		_, err := w.Write(report)
		return err
	}
	_, err := w.Write(pkt)
	return err
}

func readFullPacket(r io.Reader) ([]byte, error) {
	pkt := make([]byte, ctaphidPacketSize)
	n, err := r.Read(pkt)
	if err != nil {
		return nil, err
	}
	if n < ctaphidPacketSize {
		if _, err := io.ReadFull(r, pkt[n:]); err != nil {
			return nil, err
		}
	}
	return pkt, nil
}
