package fingerprint

import (
	"testing"

	"goproject/internal/model"
)

func TestIdentify_OpenSSH(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "OpenSSH", Protocol: "SSH", Product: "OpenSSH", Keywords: []string{"SSH", "OpenSSH"},
			BannerRegex: `SSH-.*OpenSSH`, VersionRegex: `OpenSSH[_-]([\d.p]+)`,
			OSRegex: `\b(Ubuntu)\b`, Priority: 100},
	})

	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"})
	if result.Protocol != "SSH" {
		t.Errorf("protocol: want SSH, got %s", result.Protocol)
	}
	if result.Product != "OpenSSH" {
		t.Errorf("product: want OpenSSH, got %s", result.Product)
	}
	if result.Version != "8.9p1" {
		t.Errorf("version: want 8.9p1, got %s", result.Version)
	}
	if result.OSHint != "Ubuntu" {
		t.Errorf("os_hint: want Ubuntu, got %s", result.OSHint)
	}
	if result.Confidence < 0.9 {
		t.Errorf("confidence too low: %f", result.Confidence)
	}
}

func TestIdentify_EmptyBanner(t *testing.T) {
	engine := NewEngine()
	result := engine.Identify(model.ScanItem{IP: "10.0.0.1", Port: 80, Banner: ""})
	if result.Protocol != "unknown" {
		t.Errorf("empty banner should be unknown, got %s", result.Protocol)
	}
	if result.Confidence != 0 {
		t.Errorf("empty banner confidence should be 0")
	}
}

func TestIdentify_NoMatch(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "SSH", Protocol: "SSH", Product: "OpenSSH", Keywords: []string{"SSH"}},
	})
	result := engine.Identify(model.ScanItem{IP: "10.0.0.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx"})
	if result.Protocol != "unknown" {
		t.Errorf("non-SSH on SSH rule should be unknown, got %s", result.Protocol)
	}
}

func TestIdentify_HTTP_Nginx(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "nginx", Protocol: "HTTP", Product: "nginx", Keywords: []string{"nginx"},
			BannerRegex: `nginx`, VersionRegex: `nginx/([\d.]+)`, Priority: 100},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0"})
	if result.Protocol != "HTTP" {
		t.Errorf("protocol: want HTTP, got %s", result.Protocol)
	}
	if result.Product != "nginx" {
		t.Errorf("product: want nginx, got %s", result.Product)
	}
	if result.Version != "1.18.0" {
		t.Errorf("version: want 1.18.0, got %s", result.Version)
	}
}

func TestIdentify_MySQL(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "MySQL", Protocol: "MySQL", Product: "MySQL", Keywords: []string{"mysql_native_password"},
			BannerRegex: `mysql_native_password`, VersionRegex: `(\d+\.\d+\.\d+)`, Priority: 100},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 3306, Banner: "8.0.32\x00\x00\x00\x00mysql_native_password"})
	if result.Protocol != "MySQL" {
		t.Errorf("protocol: want MySQL, got %s", result.Protocol)
	}
}

func TestIdentify_Redis(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "Redis", Protocol: "Redis", Product: "Redis", Keywords: []string{"redis"},
			BannerRegex: `-NOAUTH|redis`, VersionRegex: `redis_version:([\d.]+)`, Priority: 100},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 6379, Banner: "-NOAUTH Authentication required.\nredis_version:7.0.8"})
	if result.Protocol != "Redis" {
		t.Errorf("protocol: want Redis, got %s", result.Protocol)
	}
	if result.Version != "7.0.8" {
		t.Errorf("version: want 7.0.8, got %s", result.Version)
	}
}

func TestIdentify_FTP_vsftpd(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "vsftpd", Protocol: "FTP", Product: "vsftpd", Keywords: []string{"vsftpd"},
			BannerRegex: `vsftpd`, VersionRegex: `vsftpd[ _-]?([\d.]+)`, Priority: 100},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 21, Banner: "220 (vsFTPd 3.0.3)"})
	if result.Protocol != "FTP" {
		t.Errorf("protocol: want FTP, got %s", result.Protocol)
	}
	if result.Product != "vsftpd" {
		t.Errorf("product: want vsftpd, got %s", result.Product)
	}
}

func TestIdentify_Apache(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "Apache", Protocol: "HTTP", Product: "Apache httpd", Keywords: []string{"Apache"},
			BannerRegex: `Apache`, VersionRegex: `Apache/([\d.]+)`, Priority: 100},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)"})
	if result.Protocol != "HTTP" {
		t.Errorf("protocol: want HTTP, got %s", result.Protocol)
	}
	if result.Product != "Apache httpd" {
		t.Errorf("product: want Apache httpd, got %s", result.Product)
	}
	if result.Version != "2.4.41" {
		t.Errorf("version: want 2.4.41, got %s", result.Version)
	}
	if result.OSHint != "Ubuntu" {
		t.Errorf("os_hint: want Ubuntu, got %s", result.OSHint)
	}
}

func TestIdentify_Jetty(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "Jetty", Protocol: "HTTP", Product: "Jetty", Keywords: []string{"Jetty"},
			BannerRegex: `Jetty`, VersionRegex: `Jetty\((\d+\.\d+\.\d+)`, Priority: 80},
	})
	result := engine.Identify(model.ScanItem{IP: "1.1.1.1", Port: 8080, Banner: "HTTP/1.1 404 Not Found\r\nServer: Jetty(9.4.48.v20220622)"})
	if result.Protocol != "HTTP" {
		t.Errorf("protocol: want HTTP, got %s", result.Protocol)
	}
	if result.Product != "Jetty" {
		t.Errorf("product: want Jetty, got %s", result.Product)
	}
	if result.Version != "9.4.48" {
		t.Errorf("version: want 9.4.48, got %s", result.Version)
	}
}

func TestIdentifyBatch(t *testing.T) {
	engine := NewEngine()
	engine.LoadRules([]model.Rule{
		{Name: "SSH", Protocol: "SSH", Product: "OpenSSH", Keywords: []string{"SSH", "OpenSSH"},
			BannerRegex: `SSH-.*OpenSSH`, VersionRegex: `OpenSSH[_-]([\d.p]+)`, Priority: 100},
		{Name: "HTTP", Protocol: "HTTP", Product: "nginx", Keywords: []string{"nginx"},
			BannerRegex: `nginx`, VersionRegex: `nginx/([\d.]+)`, Priority: 90},
	})
	items := []model.ScanItem{
		{IP: "1.1.1.1", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1"},
		{IP: "2.2.2.2", Port: 80, Banner: "nginx/1.18.0"},
		{IP: "3.3.3.3", Port: 12345, Banner: "some random garbage data!!!"},
	}
	results := engine.IdentifyBatch(items)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0].Protocol != "SSH" {
		t.Errorf("[0] expected SSH, got %s", results[0].Protocol)
	}
	if results[1].Protocol != "HTTP" {
		t.Errorf("[1] expected HTTP, got %s", results[1].Protocol)
	}
	// 第三条认不出来也不算错，protocol 为 unknown
	if results[2].Protocol != "unknown" {
		t.Errorf("[2] expected unknown, got %s", results[2].Protocol)
	}
	if results[2].Confidence != 0 {
		t.Errorf("[2] expected confidence 0, got %f", results[2].Confidence)
	}
}
