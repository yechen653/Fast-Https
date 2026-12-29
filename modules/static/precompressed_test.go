package static

import (
	"bytes"
	"compress/gzip"
	"fast-https/config"
	"fast-https/core"
	"fast-https/runtime/listener"
	"fast-https/runtime/request"
	"fast-https/runtime/response"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStaticServesFreshPrecompressedSidecar(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "bundle.js")
	origBody := []byte(strings.Repeat("console.log('original');", 64))
	if err := os.WriteFile(origPath, origBody, 0o644); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if err := os.Chtimes(origPath, t0, t0); err != nil {
		t.Fatal(err)
	}

	// 写入一个带标记内容的 .gz 旁路文件（mtime >= orig），验证命中预压缩而非实时压缩原文件。
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("PRECOMPRESSED-MARKER"))
	_ = gw.Close()
	gzPath := origPath + ".gz"
	if err := os.WriteFile(gzPath, gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(gzPath, t0.Add(time.Second), t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	call := func() *response.Response {
		req := request.RequestInit(true)
		req.Method = "GET"
		req.Path = "/bundle.js"
		req.Protocol = "HTTP/2.0"
		req.Headers["Accept-Encoding"] = "gzip"
		req.Encoding = []string{"gzip"}
		ev := &core.Event{
			RR:         core.RRcircle{Req: req, Res: response.ResponseInit()},
			EventWrite: func(_ *core.Event, _ []byte) error { return nil },
		}
		cfg := &listener.ListenCfg{
			Type:       config.LOCAL,
			Path:       "/",
			StaticRoot: dir,
			Zip:        config.ZIP_GZIP,
		}
		StaticEvent(cfg, ev)
		return ev.RR.Res
	}

	// 1. 新鲜 .gz 旁路文件应直接通过 BodyReader 流式发送（零实时压缩）
	res := call()
	if res.Headers["Content-Encoding"] != "gzip" {
		t.Fatalf("expected Content-Encoding=gzip, got %q", res.Headers["Content-Encoding"])
	}
	if res.BodyReader == nil {
		t.Fatal("expected precompressed .gz to be served via streaming BodyReader")
	}
	raw, err := io.ReadAll(res.BodyReader)
	_ = res.BodyReader.Close()
	if err != nil {
		t.Fatalf("read BodyReader: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	decoded, _ := io.ReadAll(gr)
	_ = gr.Close()
	if string(decoded) != "PRECOMPRESSED-MARKER" {
		t.Fatalf("expected precompressed marker, got %q", string(decoded))
	}

	// 2. 当 .gz 比原文件旧时，必须忽略过期旁路文件并回退实时压缩原文件
	if err := os.Chtimes(gzPath, t0.Add(-time.Minute), t0.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	resStale := call()
	if resStale.BodyReader != nil {
		_ = resStale.BodyReader.Close()
		t.Fatal("stale .gz sidecar should not be used")
	}
	gr2, err := gzip.NewReader(bytes.NewReader(resStale.Body))
	if err != nil {
		t.Fatalf("gzip reader stale fallback: %v", err)
	}
	decoded2, _ := io.ReadAll(gr2)
	_ = gr2.Close()
	if !bytes.Equal(decoded2, origBody) {
		t.Fatal("expected real-time compressed original body when sidecar is stale")
	}
}
