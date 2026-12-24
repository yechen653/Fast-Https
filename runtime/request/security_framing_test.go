package request

import (
	"errors"
	"io"
	"testing"
)

// TestReadChunkedSizeOverflow 回归 RT-001：极大十六进制分块长度不得因 uint64→int
// 溢出为负数而绕过 maxBodySize 检查。
func TestReadChunkedSizeOverflow(t *testing.T) {
	noMore := func() ([]byte, error) { return nil, io.EOF }

	for _, raw := range []string{
		"ffffffffffffffff\r\nabc\r\n0\r\n\r\n",
		"8000000000000000\r\nabc\r\n0\r\n\r\n",
		"7ffffffffffffffe\r\nabc\r\n0\r\n\r\n",
	} {
		_, err := ReadChunked([]byte(raw), noMore, 1024)
		if !errors.Is(err, ErrChunkedBody) && !errors.Is(err, ErrBodyTooLarge) {
			t.Fatalf("ReadChunked(%q) err = %v, want ErrChunkedBody or ErrBodyTooLarge", raw, err)
		}
		_, errUnlimited := ReadChunked([]byte(raw), noMore, 0)
		if !errors.Is(errUnlimited, ErrChunkedBody) {
			t.Fatalf("ReadChunked(%q, max=0) err = %v, want ErrChunkedBody", raw, errUnlimited)
		}
	}

	// 多块累计超过 max 时通过减法比较稳定返回 ErrBodyTooLarge。
	_, err := ReadChunked([]byte("6\r\n123456\r\n6\r\n789012\r\n0\r\n\r\n"), noMore, 10)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("cumulative overflow err = %v, want ErrBodyTooLarge", err)
	}
}

// TestParseHeaderMultipleTransferEncoding 回归 S-01a：多行 Transfer-Encoding
// 必须按逗号合并；最终编码非 chunked 时必须拒绝。
func TestParseHeaderMultipleTransferEncoding(t *testing.T) {
	t.Run("merges valid gzip then chunked", func(t *testing.T) {
		raw := "POST / HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"transfer-encoding: gzip\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n0\r\n\r\n"
		req := RequestInit(false)
		if err := req.ParseHeader([]byte(raw)); err != RequestOk {
			t.Fatalf("ParseHeader() = %v, want RequestOk", err)
		}
		if got := req.GetTransferEncoding(); got != "gzip, chunked" {
			t.Fatalf("Transfer-Encoding = %q, want %q", got, "gzip, chunked")
		}
	})

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{
			name: "chunked then gzip",
			raw: "POST / HTTP/1.1\r\nHost: example.com\r\n" +
				"Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
		},
		{
			name: "chunked then identity",
			raw: "POST / HTTP/1.1\r\nHost: example.com\r\n" +
				"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n",
		},
		{
			name: "single identity without chunked",
			raw: "POST / HTTP/1.1\r\nHost: example.com\r\n" +
				"Transfer-Encoding: identity\r\n\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := RequestInit(false)
			if err := req.ParseHeader([]byte(tc.raw)); err != InvalidHeaders {
				t.Fatalf("ParseHeader() = %v, want InvalidHeaders", err)
			}
		})
	}
}

// TestParseHeaderMultipartMissingBoundaryRejected 回归 S-08a：无 Content-Length
// 且缺少 boundary 的 multipart/form-data 请求必须返回 400（InvalidHeaders）。
func TestParseHeaderMultipartMissingBoundaryRejected(t *testing.T) {
	t.Run("missing boundary without CL rejected", func(t *testing.T) {
		raw := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: multipart/form-data\r\n\r\n"
		req := RequestInit(false)
		if err := req.ParseHeader([]byte(raw)); err != InvalidHeaders {
			t.Fatalf("ParseHeader() = %v, want InvalidHeaders", err)
		}
	})

	t.Run("empty boundary without CL rejected", func(t *testing.T) {
		raw := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: multipart/form-data; boundary=\r\n\r\n"
		req := RequestInit(false)
		if err := req.ParseHeader([]byte(raw)); err != InvalidHeaders {
			t.Fatalf("ParseHeader() = %v, want InvalidHeaders", err)
		}
	})

	t.Run("missing boundary with explicit CL allowed", func(t *testing.T) {
		raw := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: multipart/form-data\r\nContent-Length: 4\r\n\r\ndata"
		req := RequestInit(false)
		if err := req.ParseHeader([]byte(raw)); err != RequestOk {
			t.Fatalf("ParseHeader() = %v, want RequestOk", err)
		}
	})
}
