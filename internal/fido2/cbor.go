package fido2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
)

// Minimal canonical CBOR (RFC 8949 / CTAP2 canonical CBOR) encoder and decoder.
// Zero external dependencies; covers all types used in CTAP2 messages:
// unsigned/negative integers, byte strings, text strings, arrays, maps, bools, null.

const (
	cborUint   = 0 << 5
	cborNegInt = 1 << 5
	cborBstr   = 2 << 5
	cborTstr   = 3 << 5
	cborArray  = 4 << 5
	cborMap    = 5 << 5
	cborSimple = 7 << 5
)

// cborMapEntry represents a single key-value pair for CTAP2 CBOR maps.
type cborMapEntry struct {
	Key any // int, uint64, or string
	Val any
}

func cborEncode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := cborWrite(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func cborWrite(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteByte(cborSimple | 22)
	case bool:
		if x {
			buf.WriteByte(cborSimple | 21)
		} else {
			buf.WriteByte(cborSimple | 20)
		}
	case int:
		return cborWriteInt64(buf, int64(x))
	case int32:
		return cborWriteInt64(buf, int64(x))
	case int64:
		return cborWriteInt64(buf, x)
	case uint:
		cborWriteMajorUint(buf, cborUint, uint64(x))
	case uint8:
		cborWriteMajorUint(buf, cborUint, uint64(x))
	case uint32:
		cborWriteMajorUint(buf, cborUint, uint64(x))
	case uint64:
		cborWriteMajorUint(buf, cborUint, x)
	case []byte:
		cborWriteMajorUint(buf, cborBstr, uint64(len(x)))
		buf.Write(x)
	case string:
		cborWriteMajorUint(buf, cborTstr, uint64(len(x)))
		buf.WriteString(x)
	case []any:
		cborWriteMajorUint(buf, cborArray, uint64(len(x)))
		for _, item := range x {
			if err := cborWrite(buf, item); err != nil {
				return err
			}
		}
	case []cborMapEntry:
		// CTAP2 canonical CBOR requires keys sorted by encoded byte length then lexicographically.
		type encKV struct {
			k []byte
			v []byte
		}
		items := make([]encKV, 0, len(x))
		for _, kv := range x {
			kb, err := cborEncode(kv.Key)
			if err != nil {
				return err
			}
			vb, err := cborEncode(kv.Val)
			if err != nil {
				return err
			}
			items = append(items, encKV{k: kb, v: vb})
		}
		sort.Slice(items, func(i, j int) bool {
			if len(items[i].k) != len(items[j].k) {
				return len(items[i].k) < len(items[j].k)
			}
			return bytes.Compare(items[i].k, items[j].k) < 0
		})
		cborWriteMajorUint(buf, cborMap, uint64(len(items)))
		for _, it := range items {
			buf.Write(it.k)
			buf.Write(it.v)
		}
	case map[int]any:
		entries := make([]cborMapEntry, 0, len(x))
		for k, val := range x {
			entries = append(entries, cborMapEntry{Key: k, Val: val})
		}
		return cborWrite(buf, entries)
	case map[string]any:
		entries := make([]cborMapEntry, 0, len(x))
		for k, val := range x {
			entries = append(entries, cborMapEntry{Key: k, Val: val})
		}
		return cborWrite(buf, entries)
	default:
		return fmt.Errorf("unsupported CBOR type %T", v)
	}
	return nil
}

func cborWriteInt64(buf *bytes.Buffer, n int64) error {
	if n >= 0 {
		cborWriteMajorUint(buf, cborUint, uint64(n))
	} else {
		cborWriteMajorUint(buf, cborNegInt, uint64(-1-n))
	}
	return nil
}

func cborWriteMajorUint(buf *bytes.Buffer, major byte, val uint64) {
	switch {
	case val < 24:
		buf.WriteByte(major | byte(val))
	case val <= math.MaxUint8:
		buf.WriteByte(major | 24)
		buf.WriteByte(byte(val))
	case val <= math.MaxUint16:
		buf.WriteByte(major | 25)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(val))
		buf.Write(b[:])
	case val <= math.MaxUint32:
		buf.WriteByte(major | 26)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		buf.Write(b[:])
	default:
		buf.WriteByte(major | 27)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], val)
		buf.Write(b[:])
	}
}

type cborDecoder struct {
	data []byte
	pos  int
}

func cborDecode(data []byte) (any, error) {
	d := &cborDecoder{data: data}
	return d.readItem()
}

func (d *cborDecoder) readByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, fmt.Errorf("unexpected EOF in CBOR at %d", d.pos)
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *cborDecoder) readBytes(n uint64) ([]byte, error) {
	if n > uint64(len(d.data)-d.pos) {
		return nil, fmt.Errorf("CBOR length %d exceeds remaining %d bytes", n, len(d.data)-d.pos)
	}
	out := make([]byte, n)
	copy(out, d.data[d.pos:d.pos+int(n)])
	d.pos += int(n)
	return out, nil
}

func (d *cborDecoder) readArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := d.readByte()
		return uint64(b), err
	case ai == 25:
		b, err := d.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(b)), nil
	case ai == 26:
		b, err := d.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(b)), nil
	case ai == 27:
		b, err := d.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	default:
		return 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

func (d *cborDecoder) readItem() (any, error) {
	ib, err := d.readByte()
	if err != nil {
		return nil, err
	}
	major := ib & 0xe0
	ai := ib & 0x1f

	switch major {
	case cborUint:
		v, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		return int64(v), nil
	case cborNegInt:
		v, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		return -1 - int64(v), nil
	case cborBstr:
		n, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		return d.readBytes(n)
	case cborTstr:
		n, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		b, err := d.readBytes(n)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case cborArray:
		n, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		arr := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			item, err := d.readItem()
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		return arr, nil
	case cborMap:
		n, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		m := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			k, err := d.readItem()
			if err != nil {
				return nil, err
			}
			v, err := d.readItem()
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case cborSimple:
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			_, err := d.readArg(ai)
			return nil, err
		}
	default:
		// Tag (major 6): skip tag number and decode inner item.
		if _, err := d.readArg(ai); err != nil {
			return nil, err
		}
		return d.readItem()
	}
}

// Helper accessors for decoded CBOR maps.
func cborAsMap(v any) (map[any]any, bool) {
	m, ok := v.(map[any]any)
	return m, ok
}

func cborGetInt(m map[any]any, key any) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	return n, ok
}

func cborGetBytes(m map[any]any, key any) ([]byte, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}

func cborGetString(m map[any]any, key any) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func cborGetBool(m map[any]any, key any) (bool, bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func cborGetSlice(m map[any]any, key any) ([]any, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	s, ok := v.([]any)
	return s, ok
}
