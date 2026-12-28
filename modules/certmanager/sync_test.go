package certmanager

import (
	"fast-https/config"
	"path/filepath"
	"testing"
)

func TestCertPathsCustomCertAndMultiDomainACME(t *testing.T) {
	prev := config.Current().Servers
	t.Cleanup(func() { config.Current().Servers = prev })

	customCert := "/custom/tls/primary.crt"
	customKey := "/custom/tls/primary.key"

	config.Current().Servers = []config.Server{
		{
			// 非 SSL 端口不应影响 ACME 证书路径解析
			Listen:            "80",
			ServerName:        "example.com www.example.com",
			SSLCertificate:    "/wrong/non-ssl.crt",
			SSLCertificateKey: "/wrong/non-ssl.key",
		},
		{
			// 多域名 SSL server 块 + 自定义 ssl_certificate/ssl_certificate_key
			Listen:            "443 ssl h2",
			ServerName:        "Example.COM. www.example.com api.example.com",
			SSLCertificate:    customCert,
			SSLCertificateKey: customKey,
		},
		{
			// 单域名 SSL server 块 + 自定义证书路径
			Listen:            "443 ssl",
			ServerName:        "solo.example.org",
			SSLCertificate:    "/custom/tls/solo.pem",
			SSLCertificateKey: "/custom/tls/solo-key.pem",
		},
		{
			// 未配置自定义证书路径的 SSL server 块 -> 走 CERT_DIR 兜底
			Listen:     "443 ssl",
			ServerName: "default.example.net",
		},
	}

	// 1. 多域名主域名：必须对齐到自定义 ssl_certificate / ssl_certificate_key
	c, k := certPaths(normalizeName("EXAMPLE.COM"))
	if c != customCert || k != customKey {
		t.Fatalf("primary domain = (%q, %q), want (%q, %q)", c, k, customCert, customKey)
	}

	// 2. 多域名别名：必须落到 config.CERT_DIR/<alias>.pem，不覆盖主域名自定义证书
	for _, alias := range []string{"www.example.com", "api.example.com"} {
		c, k := certPaths(normalizeName(alias))
		wantC := filepath.Join(config.CERT_DIR, alias) + ".pem"
		wantK := filepath.Join(config.CERT_DIR, alias) + "-key.pem"
		if c != wantC || k != wantK {
			t.Fatalf("alias %q = (%q, %q), want (%q, %q)", alias, c, k, wantC, wantK)
		}
	}

	// 3. 单域名自定义路径：对齐自定义路径
	c, k = certPaths("solo.example.org")
	if c != "/custom/tls/solo.pem" || k != "/custom/tls/solo-key.pem" {
		t.Fatalf("solo domain = (%q, %q), want custom paths", c, k)
	}

	// 4. 未配置自定义路径的域名：对齐 CERT_DIR 兜底路径
	c, k = certPaths("default.example.net")
	wantC := filepath.Join(config.CERT_DIR, "default.example.net") + ".pem"
	wantK := filepath.Join(config.CERT_DIR, "default.example.net") + "-key.pem"
	if c != wantC || k != wantK {
		t.Fatalf("default domain = (%q, %q), want (%q, %q)", c, k, wantC, wantK)
	}
}
