package pipeline

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"

	"fast-https/runtime/response"
)

// StatusWriter 包装标准库 http.ResponseWriter，用于单一出口统一统计状态码与响应字节数。
//
// 关键契约：
//   - 实现 Unwrap() http.ResponseWriter（Go 1.20+），保证 http.ResponseController 能穿透调用 Flush/Hijack/Deadline；
//   - 显式实现 ReadFrom(io.Reader)，当底层 ResponseWriter 实现 io.ReaderFrom 时转发调用，
//     保留 Linux sendfile 零拷贝路径，同时精确累加写出字节数；
//   - 显式转发 Flush() 与 Hijack()，兼容直接做类型断言的调用方（SSE / WebSocket）。
type StatusWriter struct {
	w           http.ResponseWriter
	status      int
	written     int64
	wroteHeader bool
}

var statusWriterPool = sync.Pool{
	New: func() any {
		return &StatusWriter{}
	},
}

func acquireStatusWriter(w http.ResponseWriter) *StatusWriter {
	sw := statusWriterPool.Get().(*StatusWriter)
	sw.w = w
	sw.status = 0
	sw.written = 0
	sw.wroteHeader = false
	return sw
}

func releaseStatusWriter(sw *StatusWriter) {
	sw.w = nil
	sw.status = 0
	sw.written = 0
	sw.wroteHeader = false
	statusWriterPool.Put(sw)
}

// Header 返回底层响应头映射。
func (sw *StatusWriter) Header() http.Header {
	return sw.w.Header()
}

// WriteHeader 记录最终状态码，并在响应头冻结前统一补齐 security.headers 安全响应头，
// 然后转发到底层 ResponseWriter（重复调用忽略）。
func (sw *StatusWriter) WriteHeader(code int) {
	if sw.wroteHeader {
		return
	}
	response.ApplySecurityHeadersToHTTP(sw.w.Header())
	sw.status = code
	sw.wroteHeader = true
	sw.w.WriteHeader(code)
}

// Write 写出响应体并累加写出字节数；若尚未显式调用 WriteHeader，按标准库语义默认为 200 OK。
func (sw *StatusWriter) Write(p []byte) (int, error) {
	if !sw.wroteHeader {
		sw.WriteHeader(http.StatusOK)
	}
	n, err := sw.w.Write(p)
	sw.written += int64(n)
	return n, err
}

// ReadFrom 在底层 ResponseWriter 支持 io.ReaderFrom 时直接转发（保留内核 sendfile 零拷贝），
// 同时保证状态码与写出字节数记账完整。
func (sw *StatusWriter) ReadFrom(r io.Reader) (int64, error) {
	if !sw.wroteHeader {
		sw.WriteHeader(http.StatusOK)
	}
	if rf, ok := sw.w.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(r)
		sw.written += n
		return n, err
	}
	// 用仅暴露 io.Writer 的结构体包装，避免 io.Copy 再次递归命中 sw.ReadFrom。
	return io.Copy(writerOnly{sw}, r)
}

type writerOnly struct {
	io.Writer
}

// Unwrap 返回被包装的底层 http.ResponseWriter，供 http.NewResponseController 穿透调用。
func (sw *StatusWriter) Unwrap() http.ResponseWriter {
	return sw.w
}

// Flush 转发到支持 http.Flusher 的底层 ResponseWriter。
func (sw *StatusWriter) Flush() {
	if f, ok := sw.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 转发到支持 http.Hijacker 的底层 ResponseWriter（用于 WebSocket 升级等）。
func (sw *StatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := sw.w.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("underlying ResponseWriter does not implement http.Hijacker")
}

// Status 返回已写出的 HTTP 状态码（若处理器未写任何内容则返回 0）。
func (sw *StatusWriter) Status() int {
	return sw.status
}

// Written 返回已写出的响应体字节总数。
func (sw *StatusWriter) Written() int64 {
	return sw.written
}
