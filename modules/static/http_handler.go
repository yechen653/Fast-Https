package static

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"fast-https/config"
	"fast-https/infra/logging"
	"fast-https/modules/compress"
	"fast-https/runtime/listener"
	"fast-https/runtime/response"
)

// ServeHTTP 是标准库 net/http 管线的 Phase 7（CONTENT）原生静态文件处理器。
//
// 安全策略与旧引擎完全对齐：
//   - 隐藏路径段拦截（.git/.env/.htaccess → 404 + 拒绝日志）
//   - 路径穿越与 Windows 保留名防护（staticPathInRoot → 404 + 拒绝日志）
//   - symlink_policy=reject（对路径、索引文件与 try_files 候选逐一校验）
//   - 弱 ETag + RFC 9110 §13.2.2 条件请求优先级（If-None-Match 优先于 If-Modified-Since）
//
// 写出层：未压缩与 Range 响应走标准库 http.ServeContent（在 StatusWriter 下命中 io.ReaderFrom / sendfile）；
// 实时压缩响应先判 304 再按 Accept-Encoding 压缩写出。
func ServeHTTP(cfg *listener.ListenCfg, clientIP string, pathMatchLoc []int, w http.ResponseWriter, r *http.Request) {
	if cfg == nil || r == nil || r.URL == nil {
		http.NotFound(w, r)
		return
	}
	reqPath := r.URL.Path

	// 1. 隐藏路径段拦截（按请求路径判断，避免站点根本身带点目录被误杀）。
	if hiddenPathSegment(reqPath) {
		logging.RejectWarn("hidden_path", "hidden_path_segment", clientIP).Msg("request rejected")
		serveStaticNotFound(cfg, w, r)
		return
	}

	// 2. 按命中的 location 前缀截取相对子路径（与旧引擎 ev.RR.OriginPath 语义一致），再做根边界校验。
	relPath := reqPath
	if len(pathMatchLoc) == 2 && pathMatchLoc[1] >= 0 && pathMatchLoc[1] <= len(reqPath) {
		relPath = reqPath[pathMatchLoc[1]:]
	}
	joined := filepath.Join(cfg.StaticRoot, filepath.FromSlash(relPath))
	cleanPath, inRoot := staticPathInRoot(cfg.StaticRoot, joined)
	if !inRoot {
		reason, rule := "path_traversal", "static_root"
		if rName := windowsPathRejectRule(filepath.Clean(joined)); rName != "" {
			reason, rule = "invalid_path", rName
		}
		logging.RejectWarn(reason, rule, clientIP).Msg("request rejected")
		serveStaticNotFound(cfg, w, r)
		return
	}

	// 3. 文件查找（含 Trys 与 StaticIndex，逐候选执行 symlink_policy 校验）。
	var (
		file       *os.File
		fileSize   int64
		modtime    time.Time
		found      bool
		symlinkHit bool
	)
	for _, try := range cfg.Trys {
		if matched := try.UriRe.Match([]byte(reqPath)); !matched && try.Next == "" {
			continue
		}
		var blocked bool
		found, file, fileSize, modtime, blocked = dofind(cleanPath, &try, cfg.StaticRoot, cfg.SymlinkPolicy)
		symlinkHit = symlinkHit || blocked
		if found || try.Next != "" {
			break
		}
	}
	if cfg.Trys == nil {
		var blocked bool
		found, file, fileSize, modtime, blocked = dofind(cleanPath, &listener.Try{Files: cfg.StaticIndex}, cfg.StaticRoot, cfg.SymlinkPolicy)
		symlinkHit = symlinkHit || blocked
	}

	if !found || file == nil {
		if symlinkHit {
			logging.RejectWarn("symlink_rejected", "symlink_policy", clientIP).Msg("request rejected")
		}
		serveStaticNotFound(cfg, w, r)
		return
	}
	defer file.Close()

	contentType := getContentType(file.Name())
	etag := buildWeakETag(fileSize, modtime)

	w.Header().Set("Server", "Fast-Https")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", etag)
	if cfg.Zip != config.ZIP_NONE {
		w.Header().Set("Vary", "Accept-Encoding")
	}

	// 4. 实时压缩分流：仅在非 Range 请求、非超大 HEAD 且满足压缩策略与客户端 Accept-Encoding 时走压缩路径。
	const maxHeadCompressBytes = 4 << 20
	isHead := strings.EqualFold(r.Method, http.MethodHead)
	hasRange := strings.TrimSpace(r.Header.Get("Range")) != ""
	if !(isHead && fileSize > maxHeadCompressBytes) && !hasRange {
		if rule := compressibleReason(cfg, contentType, fileSize); rule == "" {
			if encoding := compress.Wanted(cfg.Zip, r.Header.Get("Accept-Encoding")); encoding != "" {
				// 先按 RFC 9110 §13.2.2 判定 304，命中则直接返回，避免无意义压缩 CPU 消耗。
				if isNotModifiedHTTP(r, etag, modtime) {
					w.Header().Set("Last-Modified", modtime.UTC().Format(http.TimeFormat))
					w.WriteHeader(http.StatusNotModified)
					return
				}
				compressed, err := compress.CompressReader(file, encoding)
				if err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Encoding", encoding)
				w.Header().Set("Last-Modified", modtime.UTC().Format(http.TimeFormat))
				w.Header().Set("Content-Length", strconv.Itoa(len(compressed)))
				w.WriteHeader(http.StatusOK)
				if !isHead {
					_, _ = w.Write(compressed)
				}
				return
			}
		}
	}

	// 5. 未压缩或 Range 请求交由标准库 http.ServeContent：
	//    原生处理 ETag/If-None-Match 优先于 If-Modified-Since、单段/多段 Range、If-Range、416 与 HEAD，
	//    并经 StatusWriter.ReadFrom 触发底层 io.ReaderFrom（Linux sendfile 零拷贝）。
	http.ServeContent(w, r, filepath.Base(file.Name()), modtime, file)
}

func isNotModifiedHTTP(r *http.Request, etag string, modtime time.Time) bool {
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		return matchIfNoneMatch(inm, etag)
	}
	if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
		if t, err := http.ParseTime(ims); err == nil && !modtime.Truncate(time.Second).After(t) {
			return true
		}
	}
	return false
}

func serveStaticNotFound(cfg *listener.ListenCfg, w http.ResponseWriter, r *http.Request) {
	if cfg != nil && strings.TrimSpace(cfg.ErrorNotFound) != "" {
		errFile := cfg.ErrorNotFound
		if !filepath.IsAbs(errFile) {
			errFile = filepath.Join(cfg.StaticRoot, filepath.FromSlash(errFile))
		}
		if cleanErr, ok := staticPathInRoot(cfg.StaticRoot, errFile); ok && !symlinkBlocked(cfg.SymlinkPolicy, cfg.StaticRoot, cleanErr) {
			if body, err := os.ReadFile(cleanErr); err == nil {
				w.Header().Set("Server", "Fast-Https")
				w.Header().Set("Content-Type", getContentType(cleanErr))
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.WriteHeader(http.StatusNotFound)
				if !strings.EqualFold(r.Method, http.MethodHead) {
					_, _ = w.Write(body)
				}
				return
			}
		}
	}
	res := response.DefaultNotFound()
	w.Header().Set("Server", "Fast-Https")
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
	w.WriteHeader(http.StatusNotFound)
	if !strings.EqualFold(r.Method, http.MethodHead) {
		_, _ = w.Write(res.Body)
	}
}
