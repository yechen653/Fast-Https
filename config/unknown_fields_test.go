package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnknownJSONFieldsWarnAndFailInStrictMode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	body := `{
		"http": {
			"servers_limit": {
				"read_timeout": 10,
				"write_timeot": 20
			},
			"server": [{
				"listen": [18080],
				"server_name": "example.test",
				"location": [{"url": "/", "type": "devmod"}]
			}]
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. 默认模式：不阻断加载，但必须产出包含未知字段名的告警
	warnings, err := ValidateConfigFileWithWarnings(cfgPath)
	if err != nil {
		t.Fatalf("default mode should not fail on unknown field, got: %v", err)
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "write_timeot") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected warning mentioning unknown field \"write_timeot\", got warnings=%v", warnings)
	}

	// 2. 严格模式：直接返回错误
	if err := ValidateConfigFileStrict(cfgPath); err == nil || !strings.Contains(err.Error(), "write_timeot") {
		t.Fatalf("strict mode expected error mentioning \"write_timeot\", got: %v", err)
	}
}
