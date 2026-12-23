// Package csa decodes CSA/1 envelopes, the binary format bouncers use to forward a client
// request to the appsec engine. Client data is opaque bytes: it is never parsed as HTTP here.
package csa

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
)

const (
	Version = 1

	MaxMetaFrame    = 64 << 10
	MaxHeaderFrame  = 64 << 10
	MaxHeaderCount  = 512
	MaxHeaderBytes  = 1 << 20
	MaxBodyFrame    = 1 << 20
	maxUnknownFrame = 64 << 10

	maxTransactionID = 128
)

const (
	frameMeta       = 0x01
	frameHeader     = 0x02
	frameHeadersEnd = 0x03
	frameBody       = 0x04
	frameBodyEnd    = 0x05

	flagCritical = 0x80
)

const (
	keyMethod        = 0x01
	keyTarget        = 0x02
	keyProtocol      = 0x03
	keyClientIP      = 0x04
	keyClientPort    = 0x05
	keyAuthority     = 0x06
	keyTransactionID = 0x07
	keyFlags         = 0x08
	keyTLSSNI        = 0x09
)

const (
	metaFlagHeadersRebuilt    = 0x01
	metaFlagTLS               = 0x02
	metaFlagHeadersIncomplete = 0x04
)

const (
	bodyComplete  = 0x00
	bodyTruncated = 0x01

	bodyEndLength   = 9
	unknownBodySize = ^uint64(0)
)

var magic = []byte("CSA")

// ErrUnsupportedVersion means the bouncer speaks another envelope version. It is a negotiation
// error, not a malformed envelope: client input can't cause it.
var ErrUnsupportedVersion = errors.New("unsupported envelope version")

// Reason says why an envelope is malformed. The values are used as metric labels.
type Reason string

const (
	ReasonBadMagic         Reason = "bad_magic"
	ReasonUnexpectedEOF    Reason = "unexpected_eof"
	ReasonTimeout          Reason = "timeout"
	ReasonReadError        Reason = "read_error"
	ReasonFrameOrder       Reason = "frame_order"
	ReasonFrameFlags       Reason = "frame_flags"
	ReasonUnknownFrame     Reason = "unknown_critical_frame"
	ReasonFrameTooLarge    Reason = "frame_too_large"
	ReasonTooManyHeaders   Reason = "too_many_headers"
	ReasonHeadersTooLarge  Reason = "headers_too_large"
	ReasonInvalidMeta      Reason = "invalid_meta"
	ReasonInvalidHeader    Reason = "invalid_header"
	ReasonInvalidEnd       Reason = "invalid_end_frame"
	ReasonBodySizeMismatch Reason = "body_size_mismatch"
	ReasonTrailingData     Reason = "trailing_data"
)

// MalformedError means the envelope can't be trusted: the request must be blocked.
type MalformedError struct {
	Reason Reason
	Err    error
}

func (e *MalformedError) Error() string {
	return fmt.Sprintf("malformed envelope (%s): %s", e.Reason, e.Err)
}

func (e *MalformedError) Unwrap() error {
	return e.Err
}

func malformed(reason Reason, format string, args ...any) error {
	return &MalformedError{Reason: reason, Err: fmt.Errorf(format, args...)}
}

// readError classifies an error returned while more of the envelope was expected.
func readError(err error) error {
	reason := ReasonReadError

	var netErr net.Error

	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		reason = ReasonUnexpectedEOF
	case errors.As(err, &netErr) && netErr.Timeout():
		reason = ReasonTimeout
	}

	return &MalformedError{Reason: reason, Err: err}
}

type Meta struct {
	Method   string
	Target   string
	Protocol string
	ClientIP string
	// ClientPort is 0 when the bouncer didn't send it.
	ClientPort    uint16
	Authority     string
	TransactionID string
	TLSSNI        string
	TLS           bool
	// HeadersRebuilt means the order and case of the headers are not from the wire.
	HeadersRebuilt bool
	// HeadersIncomplete means the client sent headers that the bouncer could not forward.
	HeadersIncomplete bool
}

type Header struct {
	Name  string
	Value string
}

type Envelope struct {
	Meta Meta
	// Headers are in the order they were sent, with their original case and duplicates.
	Headers []Header
	// Body holds at most the maxBodySize given to Decode.
	Body []byte
	// BodySize is the number of body bytes received, including those not kept in Body.
	BodySize uint64
	// Truncated means the bouncer sent only a prefix of the client body.
	Truncated bool
}

// Decode reads exactly one envelope from r, up to EOF. Body bytes past maxBodySize are discarded.
// The error is a *MalformedError or ErrUnsupportedVersion. On error, r is left partially read.
func Decode(r io.Reader, maxBodySize int64) (*Envelope, error) {
	d := decoder{r: bufio.NewReader(r), maxBodySize: maxBodySize}

	if err := d.readPreamble(); err != nil {
		return nil, err
	}

	for d.state != stateDone {
		if err := d.readFrame(); err != nil {
			return nil, err
		}
	}

	switch _, err := d.r.ReadByte(); {
	case err == nil:
		return nil, malformed(ReasonTrailingData, "data after BODY_END")
	case !errors.Is(err, io.EOF):
		return nil, readError(err)
	}

	d.env.Body = d.body.Bytes()

	return &d.env, nil
}

type state int

const (
	stateMeta state = iota
	stateHeaders
	stateBody
	stateDone
)

type decoder struct {
	r           *bufio.Reader
	maxBodySize int64
	state       state
	env         Envelope
	body        bytes.Buffer
	headerBytes uint32
}

func (d *decoder) readPreamble() error {
	var preamble [4]byte

	if _, err := io.ReadFull(d.r, preamble[:]); err != nil {
		return readError(err)
	}

	if !bytes.Equal(preamble[:3], magic) {
		return malformed(ReasonBadMagic, "got %x", preamble[:3])
	}

	if preamble[3] != Version {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, preamble[3])
	}

	return nil
}

func (d *decoder) readFrame() error {
	var header [6]byte

	if _, err := io.ReadFull(d.r, header[:]); err != nil {
		return readError(err)
	}

	frameType, critical := header[0], header[1]&flagCritical != 0
	length := binary.BigEndian.Uint32(header[2:])

	if d.state == stateMeta && frameType != frameMeta {
		return malformed(ReasonFrameOrder, "first frame has type %#02x, not META", frameType)
	}

	known := frameType >= frameMeta && frameType <= frameBodyEnd

	switch {
	case known && !critical:
		return malformed(ReasonFrameFlags, "frame type %#02x without the CRITICAL flag", frameType)
	case !known && critical:
		return malformed(ReasonUnknownFrame, "type %#02x", frameType)
	}

	switch frameType {
	case frameMeta:
		return d.readMeta(length)
	case frameHeader:
		return d.readHeader(length)
	case frameHeadersEnd:
		return d.readHeadersEnd(length)
	case frameBody:
		return d.readBody(length)
	case frameBodyEnd:
		return d.readBodyEnd(length)
	default:
		return d.skipUnknown(length)
	}
}

func (d *decoder) expect(want state, frame string) error {
	if d.state != want {
		return malformed(ReasonFrameOrder, "unexpected %s frame", frame)
	}

	return nil
}

// readPayload must only be called once length has been checked against the limit of the frame.
func (d *decoder) readPayload(length uint32) ([]byte, error) {
	payload := make([]byte, length)

	if _, err := io.ReadFull(d.r, payload); err != nil {
		return nil, readError(err)
	}

	return payload, nil
}

func checkLength(length uint32, limit uint32, frame string) error {
	if length > limit {
		return malformed(ReasonFrameTooLarge, "%s frame of %d bytes, limit is %d", frame, length, limit)
	}

	return nil
}

func (d *decoder) skipUnknown(length uint32) error {
	if err := checkLength(length, maxUnknownFrame, "unknown"); err != nil {
		return err
	}

	return d.copyN(io.Discard, int64(length))
}

func (d *decoder) copyN(dst io.Writer, n int64) error {
	if _, err := io.CopyN(dst, d.r, n); err != nil {
		return readError(err)
	}

	return nil
}

func (d *decoder) readMeta(length uint32) error {
	if err := d.expect(stateMeta, "META"); err != nil {
		return err
	}

	if err := checkLength(length, MaxMetaFrame, "META"); err != nil {
		return err
	}

	payload, err := d.readPayload(length)
	if err != nil {
		return err
	}

	meta, err := parseMeta(payload)
	if err != nil {
		return err
	}

	d.env.Meta = meta
	d.state = stateHeaders

	return nil
}

func parseMeta(payload []byte) (Meta, error) {
	var (
		meta Meta
		seen [256]bool
	)

	for len(payload) > 0 {
		if len(payload) < 3 {
			return Meta{}, malformed(ReasonInvalidMeta, "field overruns the frame")
		}

		key, length := payload[0], int(binary.BigEndian.Uint16(payload[1:3]))
		payload = payload[3:]

		if length > len(payload) {
			return Meta{}, malformed(ReasonInvalidMeta, "field %#02x overruns the frame", key)
		}

		if seen[key] {
			return Meta{}, malformed(ReasonInvalidMeta, "duplicate field %#02x", key)
		}

		seen[key] = true

		if err := meta.set(key, payload[:length]); err != nil {
			return Meta{}, err
		}

		payload = payload[length:]
	}

	for _, key := range []byte{keyMethod, keyTarget, keyProtocol, keyClientIP} {
		if !seen[key] {
			return Meta{}, malformed(ReasonInvalidMeta, "missing field %#02x", key)
		}
	}

	return meta, nil
}

func (m *Meta) set(key byte, value []byte) error {
	switch key {
	case keyMethod:
		m.Method = string(value)
	case keyTarget:
		m.Target = string(value)
	case keyProtocol:
		m.Protocol = string(value)
	case keyClientIP:
		addr, err := netip.ParseAddr(string(value))
		if err != nil || addr.Zone() != "" {
			return malformed(ReasonInvalidMeta, "invalid client_ip %q", value)
		}

		m.ClientIP = string(value)
	case keyClientPort:
		if len(value) != 2 {
			return malformed(ReasonInvalidMeta, "client_port of %d bytes", len(value))
		}

		m.ClientPort = binary.BigEndian.Uint16(value)
	case keyAuthority:
		m.Authority = string(value)
	case keyTransactionID:
		if len(value) == 0 || len(value) > maxTransactionID {
			return malformed(ReasonInvalidMeta, "transaction_id of %d bytes", len(value))
		}

		m.TransactionID = string(value)
	case keyFlags:
		if len(value) != 1 {
			return malformed(ReasonInvalidMeta, "flags of %d bytes", len(value))
		}

		m.HeadersRebuilt = value[0]&metaFlagHeadersRebuilt != 0
		m.TLS = value[0]&metaFlagTLS != 0
		m.HeadersIncomplete = value[0]&metaFlagHeadersIncomplete != 0
	case keyTLSSNI:
		m.TLSSNI = string(value)
	}

	return nil
}

func (d *decoder) readHeader(length uint32) error {
	if err := d.expect(stateHeaders, "HEADER"); err != nil {
		return err
	}

	if err := checkLength(length, MaxHeaderFrame, "HEADER"); err != nil {
		return err
	}

	if len(d.env.Headers) == MaxHeaderCount {
		return malformed(ReasonTooManyHeaders, "limit is %d", MaxHeaderCount)
	}

	d.headerBytes += length
	if d.headerBytes > MaxHeaderBytes {
		return malformed(ReasonHeadersTooLarge, "limit is %d bytes", MaxHeaderBytes)
	}

	payload, err := d.readPayload(length)
	if err != nil {
		return err
	}

	if len(payload) < 2 {
		return malformed(ReasonInvalidHeader, "frame of %d bytes", len(payload))
	}

	nameLength := int(binary.BigEndian.Uint16(payload))
	payload = payload[2:]

	if nameLength == 0 || nameLength > len(payload) {
		return malformed(ReasonInvalidHeader, "name of %d bytes with %d bytes left in the frame", nameLength, len(payload))
	}

	d.env.Headers = append(d.env.Headers, Header{
		Name:  string(payload[:nameLength]),
		Value: string(payload[nameLength:]),
	})

	return nil
}

func (d *decoder) readHeadersEnd(length uint32) error {
	if err := d.expect(stateHeaders, "HEADERS_END"); err != nil {
		return err
	}

	if length != 0 {
		return malformed(ReasonInvalidEnd, "HEADERS_END frame of %d bytes", length)
	}

	d.state = stateBody

	return nil
}

func (d *decoder) readBody(length uint32) error {
	if err := d.expect(stateBody, "BODY"); err != nil {
		return err
	}

	if err := checkLength(length, MaxBodyFrame, "BODY"); err != nil {
		return err
	}

	keep := min(int64(length), max(d.maxBodySize-int64(d.body.Len()), 0))

	if err := d.copyN(&d.body, keep); err != nil {
		return err
	}

	if err := d.copyN(io.Discard, int64(length)-keep); err != nil {
		return err
	}

	d.env.BodySize += uint64(length)

	return nil
}

func (d *decoder) readBodyEnd(length uint32) error {
	if err := d.expect(stateBody, "BODY_END"); err != nil {
		return err
	}

	if length != bodyEndLength {
		return malformed(ReasonInvalidEnd, "BODY_END frame of %d bytes", length)
	}

	payload, err := d.readPayload(length)
	if err != nil {
		return err
	}

	status, total := payload[0], binary.BigEndian.Uint64(payload[1:])

	switch status {
	case bodyComplete:
		if total != d.env.BodySize {
			return malformed(ReasonBodySizeMismatch, "complete body of %d bytes, received %d", total, d.env.BodySize)
		}
	case bodyTruncated:
		if total != unknownBodySize && total < d.env.BodySize {
			return malformed(ReasonBodySizeMismatch, "truncated body of %d bytes, received %d", total, d.env.BodySize)
		}

		d.env.Truncated = true
	default:
		return malformed(ReasonInvalidEnd, "unknown body status %#02x", status)
	}

	d.state = stateDone

	return nil
}
