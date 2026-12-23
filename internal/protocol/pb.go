package protocol

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

// Minimal proto3 wire encoder/decoder matching client-spec/proto-minimal/.
// Wire types per protobuf spec:
//   0 = varint, 1 = 64-bit, 2 = length-delimited, 5 = 32-bit.

const (
	wireVarint = 0
	wireFixed64 = 1
	wireBytes  = 2
	wireFixed32 = 5
)

type pbEncoder struct {
	buf []byte
}

func (e *pbEncoder) appendTag(fieldNum uint32, wireType uint32) {
	e.appendVarint(uint64(fieldNum<<3 | wireType))
}

func (e *pbEncoder) appendVarint(v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	e.buf = append(e.buf, tmp[:n]...)
}

func (e *pbEncoder) appendString(fieldNum uint32, s string) {
	if s == "" {
		return
	}
	e.appendTag(fieldNum, wireBytes)
	e.appendVarint(uint64(len(s)))
	e.buf = append(e.buf, s...)
}

func (e *pbEncoder) appendBytes(fieldNum uint32, b []byte) {
	if len(b) == 0 {
		return
	}
	e.appendTag(fieldNum, wireBytes)
	e.appendVarint(uint64(len(b)))
	e.buf = append(e.buf, b...)
}

func (e *pbEncoder) appendMessage(fieldNum uint32, msg []byte) {
	if len(msg) == 0 {
		return
	}
	e.appendTag(fieldNum, wireBytes)
	e.appendVarint(uint64(len(msg)))
	e.buf = append(e.buf, msg...)
}

func (e *pbEncoder) appendInt32(fieldNum uint32, v int32) {
	if v == 0 {
		return
	}
	e.appendTag(fieldNum, wireVarint)
	e.appendVarint(uint64(v))
}

func (e *pbEncoder) appendBool(fieldNum uint32, v bool) {
	if !v {
		return
	}
	e.appendTag(fieldNum, wireVarint)
	e.appendVarint(1)
}

func (e *pbEncoder) appendTimestamp(fieldNum uint32, t time.Time) {
	if t.IsZero() {
		return
	}
	var ts pbEncoder
	sec := t.Unix()
	nanos := int32(t.Nanosecond())
	if sec != 0 {
		ts.appendTag(1, wireVarint)
		ts.appendVarint(uint64(sec))
	}
	if nanos != 0 {
		ts.appendTag(2, wireVarint)
		ts.appendVarint(uint64(nanos))
	}
	e.appendMessage(fieldNum, ts.buf)
}

type pbField struct {
	Num      uint32
	WireType uint32
	Varint   uint64
	Bytes    []byte
}

func decodePBFields(data []byte) ([]pbField, error) {
	var fields []pbField
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return nil, fmt.Errorf("invalid protobuf tag at offset %d", pos)
		}
		pos += n
		fieldNum := uint32(tag >> 3)
		wireType := uint32(tag & 0x7)
		f := pbField{Num: fieldNum, WireType: wireType}

		switch wireType {
		case wireVarint:
			v, m := binary.Uvarint(data[pos:])
			if m <= 0 {
				return nil, fmt.Errorf("invalid varint for field %d", fieldNum)
			}
			pos += m
			f.Varint = v
		case wireFixed64:
			if pos+8 > len(data) {
				return nil, fmt.Errorf("truncated fixed64 for field %d", fieldNum)
			}
			pos += 8
		case wireBytes:
			length, m := binary.Uvarint(data[pos:])
			if m <= 0 || length > math.MaxInt32 {
				return nil, fmt.Errorf("invalid length for field %d", fieldNum)
			}
			pos += m
			end := pos + int(length)
			if end > len(data) {
				return nil, fmt.Errorf("truncated bytes for field %d", fieldNum)
			}
			f.Bytes = data[pos:end]
			pos = end
		case wireFixed32:
			if pos+4 > len(data) {
				return nil, fmt.Errorf("truncated fixed32 for field %d", fieldNum)
			}
			pos += 4
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type %d for field %d", wireType, fieldNum)
		}
		fields = append(fields, f)
	}
	return fields, nil
}

func decodePBTimestamp(data []byte) time.Time {
	fields, err := decodePBFields(data)
	if err != nil {
		return time.Time{}
	}
	var sec int64
	var nanos int64
	for _, f := range fields {
		switch f.Num {
		case 1:
			sec = int64(f.Varint)
		case 2:
			nanos = int64(int32(f.Varint))
		}
	}
	if sec == 0 && nanos == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nanos).UTC()
}
