package csa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

const testMaxBody = 16

// specExample is the worked example of the specification (section 9).
const specExample = `
43534101
0180000000440100 04504f535402000f 2f6c6f67696e3f6e 6578743d25324603
0008485454502f31 2e3104000a313932 2e302e322e313005 0002c82206000b65
78616d706c652e63 6f6d
0280000000110004 486f73746578616d 706c652e636f6d
02800000002f000c 436f6e74656e742d 547970656170706c 69636174696f6e2f
782d7777772d666f 726d2d75726c656e 636f646564
028000000012000e 436f6e74656e742d 4c656e6774683133
038000000000
04800000000d7573 65723d6126706173 733d62
0580000000090000 0000000000000d`

func preamble() []byte { return []byte("CSA\x01") }

func frame(frameType byte, payload ...byte) []byte {
	return flaggedFrame(frameType, 0x80, payload...)
}

func flaggedFrame(frameType, flags byte, payload ...byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{frameType, flags}, uint32(len(payload)))
	return append(b, payload...)
}

// announce is a frame header without its payload.
func announce(frameType byte, length uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{frameType, 0x80}, length)
}

func field(key byte, value string) []byte {
	b := binary.BigEndian.AppendUint16([]byte{key}, uint16(len(value)))
	return append(b, value...)
}

func requiredFields() []byte {
	return slices.Concat(field(1, "GET"), field(2, "/"), field(3, "HTTP/1.1"), field(4, "192.0.2.1"))
}

func meta(extra ...[]byte) []byte {
	return frame(1, append(requiredFields(), slices.Concat(extra...)...)...)
}

func header(name, value string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(name)))
	return frame(2, append(b, name+value...)...)
}

func headersEnd() []byte { return frame(3) }

func body(data string) []byte { return frame(4, []byte(data)...) }

func bodyEnd(status byte, total uint64) []byte {
	return frame(5, binary.BigEndian.AppendUint64([]byte{status}, total)...)
}

func envelope(parts ...[]byte) []byte {
	return append(preamble(), slices.Concat(parts...)...)
}

func specExampleBytes(t testing.TB) []byte {
	t.Helper()

	data, err := hex.DecodeString(strings.Join(strings.Fields(specExample), ""))
	require.NoError(t, err)
	require.Len(t, data, 218)

	return data
}

func TestDecodeSpecExample(t *testing.T) {
	want := &Envelope{
		Meta: Meta{
			Method:     "POST",
			Target:     "/login?next=%2F",
			Protocol:   "HTTP/1.1",
			ClientIP:   "192.0.2.10",
			ClientPort: 51234,
			Authority:  "example.com",
		},
		Headers: []Header{
			{"Host", "example.com"},
			{"Content-Type", "application/x-www-form-urlencoded"},
			{"Content-Length", "13"},
		},
		Body:     []byte("user=a&pass=b"),
		BodySize: 13,
	}

	data := specExampleBytes(t)

	got, err := Decode(bytes.NewReader(data), testMaxBody)
	require.NoError(t, err)
	require.Equal(t, want, got)

	// The outer connection can split the envelope anywhere.
	got, err = Decode(iotest.OneByteReader(bytes.NewReader(data)), testMaxBody)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestDecodeMeta(t *testing.T) {
	data := envelope(
		meta(
			field(7, strings.Repeat("x", 128)),
			field(8, "\xff"), // reserved bits must be ignored
			field(9, "sni.example.com"),
			field(0x42, "from the future"),
		),
		headersEnd(), bodyEnd(0, 0),
	)

	got, err := Decode(bytes.NewReader(data), testMaxBody)
	require.NoError(t, err)
	require.Equal(t, Meta{
		Method:            "GET",
		Target:            "/",
		Protocol:          "HTTP/1.1",
		ClientIP:          "192.0.2.1",
		TransactionID:     strings.Repeat("x", 128),
		TLSSNI:            "sni.example.com",
		TLS:               true,
		HeadersRebuilt:    true,
		HeadersIncomplete: true,
	}, got.Meta)
}

func TestDecodeMetaFlags(t *testing.T) {
	tests := []struct {
		flags string
		want  Meta
	}{
		{"\x00", Meta{}},
		{"\x01", Meta{HeadersRebuilt: true}},
		{"\x02", Meta{TLS: true}},
		{"\x04", Meta{HeadersIncomplete: true}},
	}
	for _, tc := range tests {
		t.Run(hex.EncodeToString([]byte(tc.flags)), func(t *testing.T) {
			got, err := parseMeta(append(requiredFields(), field(8, tc.flags)...))
			require.NoError(t, err)

			tc.want.Method, tc.want.Target, tc.want.Protocol, tc.want.ClientIP = "GET", "/", "HTTP/1.1", "192.0.2.1"
			require.Equal(t, tc.want, got)
		})
	}
}

func TestDecodeHeadersAreOpaque(t *testing.T) {
	want := []Header{
		{"x-B", "1"},
		{"X-a", ""},
		{"X-B", "2"},
		{"bad name\x00:\r\n", "\x00\xff\r\nInjected: 1"},
	}

	parts := [][]byte{meta()}
	for _, h := range want {
		parts = append(parts, header(h.Name, h.Value))
	}

	parts = append(parts, headersEnd(), bodyEnd(0, 0))

	got, err := Decode(bytes.NewReader(envelope(parts...)), testMaxBody)
	require.NoError(t, err)
	require.Equal(t, want, got.Headers)
}

func TestDecodeSkipsUnknownFrames(t *testing.T) {
	unknown := flaggedFrame(0xE0, 0x7F, make([]byte, maxUnknownFrame)...)

	data := envelope(
		meta(), unknown, header("A", "1"), unknown, headersEnd(), unknown, body("ab"), unknown, body("cd"), unknown, bodyEnd(0, 4),
	)

	got, err := Decode(bytes.NewReader(data), testMaxBody)
	require.NoError(t, err)
	require.Equal(t, []Header{{"A", "1"}}, got.Headers)
	require.Equal(t, "abcd", string(got.Body))
}

func TestDecodeBody(t *testing.T) {
	atLimit := strings.Repeat("a", testMaxBody)

	tests := []struct {
		name          string
		parts         [][]byte
		wantBody      string
		wantSize      uint64
		wantTruncated bool
	}{
		{"none", [][]byte{bodyEnd(0, 0)}, "", 0, false},
		{"empty frame", [][]byte{body(""), body("a"), body(""), bodyEnd(0, 1)}, "a", 1, false},
		{"at the limit", [][]byte{body(atLimit), bodyEnd(0, 16)}, atLimit, 16, false},
		{"limit inside a frame", [][]byte{body("bb"), body(atLimit), bodyEnd(0, 18)}, "bb" + atLimit[:14], 18, false},
		{"frames after the limit", [][]byte{body(atLimit), body("bb"), body("cc"), bodyEnd(0, 20)}, atLimit, 20, false},
		{"truncated, known size", [][]byte{body(atLimit), bodyEnd(1, 1<<40)}, atLimit, 16, true},
		{"truncated, unknown size", [][]byte{body(atLimit), bodyEnd(1, unknownBodySize)}, atLimit, 16, true},
		{"truncated, nothing sent", [][]byte{bodyEnd(1, 1<<40)}, "", 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := envelope(append([][]byte{meta(), headersEnd()}, tc.parts...)...)

			got, err := Decode(bytes.NewReader(data), testMaxBody)
			require.NoError(t, err)
			require.Equal(t, tc.wantBody, string(got.Body))
			require.Equal(t, tc.wantSize, got.BodySize)
			require.Equal(t, tc.wantTruncated, got.Truncated)
		})
	}
}

func TestDecodeAtLimits(t *testing.T) {
	// 16 headers of 64 KiB are exactly MaxHeaderBytes.
	big := header("A", strings.Repeat("v", MaxHeaderFrame-3))

	tests := []struct {
		name    string
		headers []byte
		count   int
	}{
		{"header count", bytes.Repeat(header("A", ""), MaxHeaderCount), MaxHeaderCount},
		{"header bytes", bytes.Repeat(big, 16), 16},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Decode(bytes.NewReader(envelope(meta(), tc.headers, headersEnd(), bodyEnd(0, 0))), testMaxBody)
			require.NoError(t, err)
			require.Len(t, got.Headers, tc.count)
		})
	}

	t.Run("body frame", func(t *testing.T) {
		data := envelope(meta(), headersEnd(), body(strings.Repeat("a", MaxBodyFrame)), bodyEnd(0, MaxBodyFrame))
		got, err := Decode(bytes.NewReader(data), testMaxBody)
		require.NoError(t, err)
		require.EqualValues(t, MaxBodyFrame, got.BodySize)
	})
}

func TestDecodeMalformed(t *testing.T) {
	end := slices.Concat(headersEnd(), bodyEnd(0, 0))
	big := header("A", strings.Repeat("v", MaxHeaderFrame-3))

	tests := []struct {
		name string
		data []byte
		want Reason
	}{
		{"empty", nil, ReasonUnexpectedEOF},
		{"bad magic", []byte("GET / HTTP/1.1"), ReasonBadMagic},
		{"bad magic wins over bad version", []byte("CSB\x02"), ReasonBadMagic},
		{"no frame", preamble(), ReasonUnexpectedEOF},

		{"no META", envelope(end), ReasonFrameOrder},
		{"unknown frame before META", envelope(flaggedFrame(0xE0, 0), meta(), end), ReasonFrameOrder},
		{"two META", envelope(meta(), meta(), end), ReasonFrameOrder},
		{"two HEADERS_END", envelope(meta(), headersEnd(), headersEnd(), bodyEnd(0, 0)), ReasonFrameOrder},
		{"HEADER after HEADERS_END", envelope(meta(), headersEnd(), header("A", "1"), bodyEnd(0, 0)), ReasonFrameOrder},
		{"BODY before HEADERS_END", envelope(meta(), body("a"), headersEnd(), bodyEnd(0, 1)), ReasonFrameOrder},
		{"BODY_END before HEADERS_END", envelope(meta(), bodyEnd(0, 0)), ReasonFrameOrder},
		{"two BODY_END", envelope(meta(), end, bodyEnd(0, 0)), ReasonTrailingData},
		{"trailing byte", envelope(meta(), end, []byte{0}), ReasonTrailingData},

		{"known frame not critical", envelope(meta(), flaggedFrame(3, 0), bodyEnd(0, 0)), ReasonFrameFlags},
		{"unknown critical frame", envelope(meta(), frame(6), end), ReasonUnknownFrame},
		{"reserved type 0", envelope(meta(), frame(0), end), ReasonUnknownFrame},

		// No payload follows: the length alone must be enough to reject the frame.
		{"META too large", envelope(announce(1, MaxMetaFrame+1)), ReasonFrameTooLarge},
		{"HEADER too large", envelope(meta(), announce(2, MaxHeaderFrame+1)), ReasonFrameTooLarge},
		{"BODY too large", envelope(meta(), headersEnd(), announce(4, MaxBodyFrame+1)), ReasonFrameTooLarge},
		{"unknown too large", envelope(meta(), []byte{0xE0, 0, 0xFF, 0xFF, 0xFF, 0xFF}), ReasonFrameTooLarge},
		{"too many headers", envelope(meta(), bytes.Repeat(header("A", ""), MaxHeaderCount), announce(2, 3)), ReasonTooManyHeaders},
		{"headers too large", envelope(meta(), bytes.Repeat(big, 16), announce(2, 3)), ReasonHeadersTooLarge},

		{"missing method", envelope(frame(1, requiredFields()[6:]...), end), ReasonInvalidMeta},
		{"missing client_ip", envelope(frame(1, slices.Concat(field(1, "GET"), field(2, "/"), field(3, "HTTP/1.1"))...), end), ReasonInvalidMeta},
		{"empty META", envelope(frame(1), end), ReasonInvalidMeta},
		{"duplicate key", envelope(meta(field(2, "/other")), end), ReasonInvalidMeta},
		{"field overruns META", envelope(meta([]byte{6, 0, 2, 'a'}), end), ReasonInvalidMeta},
		{"partial field header", envelope(meta([]byte{6, 0}), end), ReasonInvalidMeta},
		{"client_ip with a port", envelope(frame(1, slices.Concat(field(1, "GET"), field(2, "/"), field(3, "HTTP/1.1"), field(4, "192.0.2.1:80"))...), end), ReasonInvalidMeta},
		{"client_ip with a zone", envelope(frame(1, slices.Concat(field(1, "GET"), field(2, "/"), field(3, "HTTP/1.1"), field(4, "fe80::1%eth0"))...), end), ReasonInvalidMeta},
		{"client_port size", envelope(meta(field(5, "\x01")), end), ReasonInvalidMeta},
		{"flags size", envelope(meta(field(8, "\x01\x01")), end), ReasonInvalidMeta},
		{"empty transaction_id", envelope(meta(field(7, "")), end), ReasonInvalidMeta},
		{"long transaction_id", envelope(meta(field(7, strings.Repeat("x", 129))), end), ReasonInvalidMeta},

		{"HEADER without name_length", envelope(meta(), frame(2, 0), end), ReasonInvalidHeader},
		{"empty header name", envelope(meta(), header("", "value"), end), ReasonInvalidHeader},
		{"header name overruns", envelope(meta(), frame(2, 0, 3, 'a', 'b'), end), ReasonInvalidHeader},

		{"HEADERS_END with payload", envelope(meta(), frame(3, 0), bodyEnd(0, 0)), ReasonInvalidEnd},
		{"BODY_END size", envelope(meta(), headersEnd(), frame(5, 0)), ReasonInvalidEnd},
		{"unknown body status", envelope(meta(), headersEnd(), bodyEnd(2, 0)), ReasonInvalidEnd},
		{"complete but short", envelope(meta(), headersEnd(), body("a"), bodyEnd(0, 2)), ReasonBodySizeMismatch},
		{"complete but long", envelope(meta(), headersEnd(), body("abc"), bodyEnd(0, 2)), ReasonBodySizeMismatch},
		{"complete with unknown size", envelope(meta(), headersEnd(), bodyEnd(0, unknownBodySize)), ReasonBodySizeMismatch},
		{"truncated but long", envelope(meta(), headersEnd(), body("abc"), bodyEnd(1, 2)), ReasonBodySizeMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env, err := Decode(bytes.NewReader(tc.data), testMaxBody)
			require.Nil(t, env)

			var malformedErr *MalformedError
			require.ErrorAs(t, err, &malformedErr)
			require.Equal(t, tc.want, malformedErr.Reason, err)
		})
	}
}

// A body cut short must never be taken for a complete one, wherever the cut is.
func TestDecodeCutAnywhere(t *testing.T) {
	data := specExampleBytes(t)

	readErrors := []struct {
		name string
		err  error
		want Reason
	}{
		{"eof", io.EOF, ReasonUnexpectedEOF},
		{"aborted transfer", io.ErrUnexpectedEOF, ReasonUnexpectedEOF},
		{"timeout", os.ErrDeadlineExceeded, ReasonTimeout},
		{"other", errors.New("connection reset"), ReasonReadError},
	}
	for _, tc := range readErrors {
		t.Run(tc.name, func(t *testing.T) {
			for cut := range data {
				_, err := Decode(io.MultiReader(bytes.NewReader(data[:cut]), iotest.ErrReader(tc.err)), testMaxBody)

				var malformedErr *MalformedError
				require.ErrorAs(t, err, &malformedErr, "cut at %d", cut)
				require.Equal(t, tc.want, malformedErr.Reason, "cut at %d", cut)
			}
		})
	}

	t.Run("no EOF after BODY_END", func(t *testing.T) {
		_, err := Decode(io.MultiReader(bytes.NewReader(data), iotest.ErrReader(os.ErrDeadlineExceeded)), testMaxBody)

		var malformedErr *MalformedError
		require.ErrorAs(t, err, &malformedErr)
		require.Equal(t, ReasonTimeout, malformedErr.Reason)
	})
}

func TestDecodeUnsupportedVersion(t *testing.T) {
	_, err := Decode(strings.NewReader("CSA\x02whatever"), testMaxBody)
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	var malformedErr *MalformedError
	require.NotErrorAs(t, err, &malformedErr)
}

func FuzzDecode(f *testing.F) {
	f.Add(specExampleBytes(f))
	f.Add(envelope(meta(field(8, "\x07")), header("A", "1"), flaggedFrame(0xE0, 0, 1, 2), headersEnd(), body("abc"), bodyEnd(1, unknownBodySize)))

	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := Decode(bytes.NewReader(data), testMaxBody)
		if err != nil {
			require.Nil(t, env)
			return
		}

		require.LessOrEqual(t, len(env.Body), testMaxBody)
		require.LessOrEqual(t, uint64(len(env.Body)), env.BodySize)

		// A valid envelope has a single possible end.
		_, err = Decode(bytes.NewReader(data[:len(data)-1]), testMaxBody)
		require.Error(t, err)

		_, err = Decode(bytes.NewReader(append(slices.Clone(data), 0)), testMaxBody)
		require.Error(t, err)
	})
}
