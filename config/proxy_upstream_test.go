package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateProxyUpstream_MultiTargetValid(t *testing.T) {
	dir := t.TempDir()
	site := `{
  "listen": [8080],
  "server_name": "api.example.com",
  "location": [
    {
      "url": "/api",
      "type": "proxy",
      "proxy_pass": ["http://10.0.0.1:8080", "http://10.0.0.2:8080"],
      "proxy_upstream": {
        "policy": "weighted_rr",
        "weights": [3, 1],
        "max_fails": 3,
        "fail_timeout": "30s",
        "retry": 1,
        "health_check": {
          "path": "/health",
          "interval": "5s",
          "timeout": "2s",
          "unhealthy_threshold": 2,
          "healthy_threshold": 2
        }
      }
    }
  ]
}`
	cfgPath := writeMinimalMainConfig(t, dir, site)
	if err := ValidateConfigFile(cfgPath); err != nil {
		t.Fatalf("expected valid multi-upstream config, got: %v", err)
	}
}

func TestValidateProxyUpstream_Errors(t *testing.T) {
	cases := []struct {
		name string
		site string
		want string
	}{
		{
			name: "invalid policy",
			site: `{"listen":[8080],"server_name":"a","location":[{"url":"/","type":"proxy","proxy_pass":["http://127.0.0.1:1","http://127.0.0.1:2"],"proxy_upstream":{"policy":"magic"}}]}`,
			want: "proxy_upstream.policy is invalid",
		},
		{
			name: "weights length mismatch",
			site: `{"listen":[8080],"server_name":"a","location":[{"url":"/","type":"proxy","proxy_pass":["http://127.0.0.1:1","http://127.0.0.1:2"],"proxy_upstream":{"weights":[3]}}]}`,
			want: "weights length",
		},
		{
			name: "non-positive weight",
			site: `{"listen":[8080],"server_name":"a","location":[{"url":"/","type":"proxy","proxy_pass":["http://127.0.0.1:1","http://127.0.0.1:2"],"proxy_upstream":{"weights":[2,0]}}]}`,
			want: "must be > 0",
		},
		{
			name: "bad health check path",
			site: `{"listen":[8080],"server_name":"a","location":[{"url":"/","type":"proxy","proxy_pass":["http://127.0.0.1:1"],"proxy_upstream":{"health_check":{"path":"health"}}}]}`,
			want: "must start with '/'",
		},
		{
			name: "negative retry",
			site: `{"listen":[8080],"server_name":"a","location":[{"url":"/","type":"proxy","proxy_pass":["http://127.0.0.1:1"],"proxy_upstream":{"retry":-1}}]}`,
			want: "retry must be >= 0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := writeMinimalMainConfig(t, t.TempDir(), tc.site)
			err := ValidateConfigFile(cfgPath)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateConfigFile(%s) err = %v, want substring %q", filepath.Base(cfgPath), err, tc.want)
			}
		})
	}
}
