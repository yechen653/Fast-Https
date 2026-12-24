package events

import (
	"context"
	"errors"
	"fast-https/config"
	"fast-https/core"
	"fast-https/runtime/listener"
	"fast-https/runtime/request"
	"fast-https/runtime/response"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func setupSmugglingTestServer(t *testing.T, maxHeader int) (*listener.Listener, chan string) {
	t.Helper()
	prevCfg := config.Current()
	prevMIME := config.MIME()
	cfg := *prevCfg
	cfg.Limit.MaxHeaderSize = maxHeader
	cfg.Limit.MaxBodySize = 4096
	config.Store(&cfg, prevMIME)
	t.Cleanup(func() { config.Store(prevCfg, prevMIME) })

	capturedBody := make(chan string, 4)
	const testType uint16 = 98
	core.RegisterHandler(int(testType),
		func(_ *listener.ListenCfg, _ *core.Event) bool { return true },
		func(_ *listener.ListenCfg, ev *core.Event) {
			capturedBody <- ev.RR.Req.Body.String()
			ev.RR.Res = response.ResponseInit()
			ev.RR.Res.FirstLine = "HTTP/1.1 200 OK"
			ev.RR.Res.Headers["Content-Length"] = "2"
			ev.RR.Res.Headers["Connection"] = "close"
			ev.RR.Res.Body = []byte("ok")
			ev.WriteResponseClose(nil)
		},
		nil,
	)
	t.Cleanup(func() { core.RegisterHandler(int(testType), nil, nil, nil) })

	loc := []listener.ListenCfg{{
		ID:         1,
		Path:       "^/",
		PathRe:     regexp.MustCompile("^/"),
		ServerName: "example.com:80",
		Type:       testType,
	}}
	lis := &listener.Listener{
		Port: "80",
		Cfg:  loc,
		HostMap: map[string][]listener.ListenCfg{
			"example.com:80":    loc,
			config.DEFAULT_PORT: loc,
		},
	}
	return lis, capturedBody
}

// TestLeadingCRLFCountsTowardMaxHeaderSize 回归 S-01b：前导 CRLF 必须计入
// max_header_size，防止攻击者以大量前导空行绕过 431 限制；同时合法前导空行
// 后的请求体边界必须正确对齐。
func TestLeadingCRLFCountsTowardMaxHeaderSize(t *testing.T) {
	lis, captured := setupSmugglingTestServer(t, 128)

	t.Run("excessive leading CRLF rejected with 431", func(t *testing.T) {
		client, server := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go HandleEvent(lis, server, ctx)

		// 60 个 "\r\n"（120 字节）+ 38 字节正常请求头 = 158 字节 > 128。
		raw := strings.Repeat("\r\n", 60) + "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
		go func() {
			_, _ = client.Write([]byte(raw))
		}()

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := io.ReadAll(client)
		_ = client.Close()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if !strings.Contains(string(resp), "431") {
			t.Fatalf("expected 431 Request Header Fields Too Large, got: %q", string(resp))
		}
	})

	t.Run("small leading CRLF with body aligns ParseBody", func(t *testing.T) {
		client, server := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go HandleEvent(lis, server, ctx)

		raw := "\r\n\r\nPOST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
		go func() {
			_, _ = client.Write([]byte(raw))
		}()

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := io.ReadAll(client)
		_ = client.Close()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if !strings.Contains(string(resp), "200 OK") {
			t.Fatalf("expected 200 OK, got: %q", string(resp))
		}
		select {
		case body := <-captured:
			if body != "hello" {
				t.Fatalf("body = %q, want %q", body, "hello")
			}
		case <-time.After(time.Second):
			t.Fatal("handler did not receive request")
		}
	})
}

// TestNoContentLengthUnsafeMethodDropsTrailingBytes 回归 S-01c：
// 既无 Content-Length 也无 Transfer-Encoding: chunked 的 POST/PUT/DELETE 请求，
// 同包紧随 "\r\n\r\n" 的字节不得被当成正文转发（防 pipelining 走私）。
func TestNoContentLengthUnsafeMethodDropsTrailingBytes(t *testing.T) {
	lis, captured := setupSmugglingTestServer(t, 4096)

	for _, method := range []string{"POST", "PUT", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			client, server := net.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go HandleEvent(lis, server, ctx)

			smuggled := method + " /a HTTP/1.1\r\nHost: example.com\r\n\r\n" +
				"GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"
			go func() {
				_, _ = client.Write([]byte(smuggled))
			}()

			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp, err := io.ReadAll(client)
			_ = client.Close()
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			if !strings.Contains(string(resp), "200 OK") {
				t.Fatalf("expected 200 OK, got: %q", string(resp))
			}
			select {
			case body := <-captured:
				if body != "" {
					t.Fatalf("%s without Content-Length carried trailing bytes as body: %q", method, body)
				}
			case <-time.After(time.Second):
				t.Fatal("handler did not receive request")
			}
		})
	}
}

type panicOnReadBody struct{ closed bool }

func (p *panicOnReadBody) Read([]byte) (int, error) {
	return 0, errors.New("body should not be read for empty DELETE")
}

func (p *panicOnReadBody) Close() error {
	p.closed = true
	return nil
}

// TestH2FillRequestSkipsEmptyDeleteBody 回归 S-22a：HTTP/2 空正文的 DELETE
// 请求应直接跳过 readH2Body，避免多余协程与缓冲分配。
func TestH2FillRequestSkipsEmptyDeleteBody(t *testing.T) {
	body := &panicOnReadBody{}
	r := &http.Request{
		Method:        http.MethodDelete,
		URL:           &url.URL{Path: "/items/42"},
		Host:          "example.com",
		Header:        http.Header{},
		Body:          body,
		ContentLength: 0,
	}
	req := request.RequestInit(true)
	if code := fillRequest(req, r); code != 0 {
		t.Fatalf("fillRequest(DELETE) = %d, want 0", code)
	}
	if !body.closed {
		t.Fatal("expected empty DELETE body to be closed without reading")
	}
}
