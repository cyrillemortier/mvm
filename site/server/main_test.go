package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupTestSite(t *testing.T) (string, *Analytics, http.Handler) {
	t.Helper()
	root := t.TempDir()

	files := map[string]string{
		"index.html":                  "<!doctype html><html><body>FR Home</body></html>",
		"doc.html":                    "<!doctype html><html><body>FR Documentation</body></html>",
		"fonctionnalites.html":        "<!doctype html><html><body>Fonctionnalites</body></html>",
		"en/index.html":               "<!doctype html><html><body>EN Home</body></html>",
		"en/doc.html":                 "<!doctype html><html><body>EN Documentation</body></html>",
		"llms.txt":                    "# MVM\nSovereign VPN Mesh\n",
		"robots.txt":                  "User-agent: *\nAllow: /\n",
		"sitemap.xml":                 "<urlset></urlset>",
		".well-known/security.txt":    "Contact: mailto:security@mortier.live\n",
		"install.sh":                  "#!/bin/sh\necho ok\n",
		"downloads/latest.json":       `{"version":"0.16.0"}`,
		"downloads/SHA256SUMS":        "deadbeef  mvm.dmg\n",
		"downloads/mvm-macos.dmg":     "DMGDATA",
		"downloads/mvm-linux.deb":     "DEBDATA",
		"downloads/mvm-windows.exe":   "EXEDATA",
		"downloads/mvm-sbom.cdx.json": `{"bomFormat":"CycloneDX"}`,
	}
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	analytics := NewAnalytics()
	srv, err := newSiteServer(root, analytics)
	if err != nil {
		t.Fatal(err)
	}
	return root, analytics, srv
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := h.Get("Content-Security-Policy"); got != cspHeaderValue {
		t.Fatalf("Content-Security-Policy = %q, want %q", got, cspHeaderValue)
	}
}

func TestPrivateAdminGuard(t *testing.T) {
	_, _, handler := setupTestSite(t)

	for _, path := range []string{"/metrics", "/api/stats"} {
		// Public host must return 404
		req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live"+path, nil)
		req.Host = "vpn.mortier.live"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s with Host=vpn.mortier.live got %d, want 404", path, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())

		// CF-Connecting-IP present must return 404 even with internal Host
		reqCF := httptest.NewRequest(http.MethodGet, "http://vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080"+path, nil)
		reqCF.Host = "vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080"
		reqCF.Header.Set("CF-Connecting-IP", "203.0.113.10")
		recCF := httptest.NewRecorder()
		handler.ServeHTTP(recCF, reqCF)
		if recCF.Code != http.StatusNotFound {
			t.Fatalf("GET %s with CF-Connecting-IP got %d, want 404", path, recCF.Code)
		}

		// X-Forwarded-Host: vpn.mortier.live must return 404
		reqXFH := httptest.NewRequest(http.MethodGet, "http://localhost:8080"+path, nil)
		reqXFH.Host = "localhost:8080"
		reqXFH.Header.Set("X-Forwarded-Host", "vpn.mortier.live")
		recXFH := httptest.NewRecorder()
		handler.ServeHTTP(recXFH, reqXFH)
		if recXFH.Code != http.StatusNotFound {
			t.Fatalf("GET %s with X-Forwarded-Host=vpn.mortier.live got %d, want 404", path, recXFH.Code)
		}

		// Cluster-local service host must return 200
		reqOK := httptest.NewRequest(http.MethodGet, "http://vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080"+path, nil)
		reqOK.Host = "vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080"
		recOK := httptest.NewRecorder()
		handler.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("GET %s with cluster.local Host got %d, want 200", path, recOK.Code)
		}
		assertSecurityHeaders(t, recOK.Header())
	}
}

func TestPulseAnalyticsAndBotFilter(t *testing.T) {
	_, _, handler := setupTestSite(t)
	humanUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

	sendPulse := func(payload string, ua string, ip string, country string) int {
		req := httptest.NewRequest(http.MethodPost, "http://vpn.mortier.live/api/pulse", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", ua)
		req.Header.Set("CF-Connecting-IP", ip)
		if country != "" {
			req.Header.Set("CF-IPCountry", country)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertSecurityHeaders(t, rec.Header())
		return rec.Code
	}

	if code := sendPulse(`{"event":"page_view","path":"/fonctionnalites","session_id":"s1","referrer":"https://news.ycombinator.com/item?id=1"}`, humanUA, "198.51.100.42", "FR"); code != http.StatusNoContent {
		t.Fatalf("page_view got %d, want 204", code)
	}
	if code := sendPulse(`{"event":"plugin_toggle","path":"/","session_id":"s1","target":"si-souverain"}`, humanUA, "198.51.100.42", "FR"); code != http.StatusNoContent {
		t.Fatalf("plugin_toggle got %d, want 204", code)
	}
	if code := sendPulse(`{"event":"simulator_change","path":"/","session_id":"s1","target":"pro:pro_11_50"}`, humanUA, "198.51.100.42", "FR"); code != http.StatusNoContent {
		t.Fatalf("simulator_change got %d, want 204", code)
	}
	// Second distinct visitor on EN page
	if code := sendPulse(`{"event":"page_view","path":"/en/license","session_id":"s2","referrer":""}`, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148", "100.64.0.12", ""); code != http.StatusNoContent {
		t.Fatalf("second visitor got %d, want 204", code)
	}
	// Bot must be ignored from human pulse metrics
	if code := sendPulse(`{"event":"page_view","path":"/","session_id":"bot"}`, "Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)", "203.0.113.5", "US"); code != http.StatusNoContent {
		t.Fatalf("bot pulse got %d, want 204", code)
	}

	// Verify /metrics output
	reqM := httptest.NewRequest(http.MethodGet, "http://vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080/metrics", nil)
	reqM.Host = "vpn-mesh-site-service.vpn-mesh-site.svc.cluster.local:8080"
	recM := httptest.NewRecorder()
	handler.ServeHTTP(recM, reqM)
	if recM.Code != http.StatusOK {
		t.Fatalf("/metrics got %d, want 200", recM.Code)
	}
	body := recM.Body.String()

	expectedSubstrings := []string{
		"vpn_site_unique_visitors_24h 2",
		`vpn_site_web_events_total{event="page_view",device="desktop",os="Linux"} 1`,
		`vpn_site_web_events_total{event="page_view",device="mobile",os="iOS"} 1`,
		`vpn_site_page_views_total{page="/fonctionnalites",lang="fr"} 1`,
		`vpn_site_page_views_total{page="/en/license",lang="en"} 1`,
		`vpn_site_plugin_toggles_total{plugin="si-souverain"} 1`,
		`vpn_site_simulator_runs_total{usage="pro",bucket="pro_11_50"} 1`,
		`vpn_site_countries_total{country="FR"} 1`,
		`vpn_site_countries_total{country="LAN"} 1`,
		`vpn_site_referrers_total{referrer="news.ycombinator.com"} 1`,
		`vpn_site_referrers_total{referrer="direct"} 1`,
		"# TYPE vpn_site_downloads_total counter",
		"# TYPE vpn_site_seo_bot_crawls_total counter",
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q\nGot:\n%s", want, body)
		}
	}

	// Verify /api/stats returns valid JSON with unique_visitors_24h == 2
	reqS := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/stats", nil)
	reqS.Host = "localhost:8080"
	recS := httptest.NewRecorder()
	handler.ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK {
		t.Fatalf("/api/stats got %d, want 200", recS.Code)
	}
	var snap statsSnapshot
	if err := json.Unmarshal(recS.Body.Bytes(), &snap); err != nil {
		t.Fatalf("invalid /api/stats JSON: %v", err)
	}
	if snap.UniqueVisitors24h != 2 {
		t.Fatalf("UniqueVisitors24h = %d, want 2", snap.UniqueVisitors24h)
	}
}

func TestSEOBotCrawlsAndDownloads(t *testing.T) {
	_, _, handler := setupTestSite(t)

	bots := []struct {
		ua, path, wantMetric string
	}{
		{"Mozilla/5.0 (compatible; GPTBot/1.0)", "/", `vpn_site_seo_bot_crawls_total{bot="gptbot",target="html"} 1`},
		{"ClaudeBot/1.0 (+claudebot@anthropic.com)", "/llms.txt", `vpn_site_seo_bot_crawls_total{bot="claudebot",target="llms_txt"} 1`},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "/sitemap.xml", `vpn_site_seo_bot_crawls_total{bot="googlebot",target="sitemap_xml"} 1`},
	}
	for _, b := range bots {
		req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live"+b.path, nil)
		req.Header.Set("User-Agent", b.ua)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s as %s got %d, want 200", b.path, b.ua, rec.Code)
		}
	}

	// Downloads (and ensure latest.json / SHA256SUMS are excluded from download count)
	for _, p := range []string{"/install.sh", "/downloads/mvm-macos.dmg", "/downloads/latest.json", "/downloads/SHA256SUMS"} {
		req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live"+p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s got %d, want 200", p, rec.Code)
		}
	}

	reqM := httptest.NewRequest(http.MethodGet, "http://localhost:8080/metrics", nil)
	reqM.Host = "localhost:8080"
	recM := httptest.NewRecorder()
	handler.ServeHTTP(recM, reqM)
	metrics := recM.Body.String()

	for _, b := range bots {
		if !strings.Contains(metrics, b.wantMetric) {
			t.Fatalf("metrics missing %q\n%s", b.wantMetric, metrics)
		}
	}
	for _, wantDL := range []string{
		`vpn_site_downloads_total{platform="linux",format="install_sh"} 1`,
		`vpn_site_downloads_total{platform="macos",format="dmg"} 1`,
	} {
		if !strings.Contains(metrics, wantDL) {
			t.Fatalf("metrics missing %q\n%s", wantDL, metrics)
		}
	}
}

func TestStaticCleanURLsHeadersAndGzip(t *testing.T) {
	_, _, handler := setupTestSite(t)

	// Clean URL /fonctionnalites -> fonctionnalites.html + gzip
	req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live/fonctionnalites", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /fonctionnalites got %d, want 200", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header())
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	unzipped, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || !strings.Contains(string(unzipped), "Fonctionnalites") {
		t.Fatalf("unexpected unzipped body: %q (err=%v)", string(unzipped), err)
	}

	// /en/ -> en/index.html
	reqEN := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live/en/", nil)
	recEN := httptest.NewRecorder()
	handler.ServeHTTP(recEN, reqEN)
	if recEN.Code != http.StatusOK || !strings.Contains(recEN.Body.String(), "EN Home") {
		t.Fatalf("GET /en/ got %d %q", recEN.Code, recEN.Body.String())
	}
	assertSecurityHeaders(t, recEN.Header())

	// Binary .dmg must NEVER be gzipped and must have max-age=86400
	reqDMG := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live/downloads/mvm-macos.dmg", nil)
	reqDMG.Header.Set("Accept-Encoding", "gzip")
	recDMG := httptest.NewRecorder()
	handler.ServeHTTP(recDMG, reqDMG)
	if recDMG.Code != http.StatusOK {
		t.Fatalf("GET .dmg got %d", recDMG.Code)
	}
	if recDMG.Header().Get("Content-Encoding") != "" {
		t.Fatalf("binary .dmg must not be gzipped, got %q", recDMG.Header().Get("Content-Encoding"))
	}
	if recDMG.Header().Get("Cache-Control") != "public, max-age=86400" {
		t.Fatalf(".dmg Cache-Control = %q", recDMG.Header().Get("Cache-Control"))
	}

	// /sante health check must return 200 ok\n and not count in analytics
	reqHealth := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live/sante", nil)
	recHealth := httptest.NewRecorder()
	handler.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK || recHealth.Body.String() != "ok\n" {
		t.Fatalf("GET /sante got %d %q", recHealth.Code, recHealth.Body.String())
	}
	assertSecurityHeaders(t, recHealth.Header())

	// Path traversal blocked
	reqTrav := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live/../../etc/passwd", nil)
	recTrav := httptest.NewRecorder()
	handler.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code != http.StatusNotFound {
		t.Fatalf("path traversal got %d, want 404", recTrav.Code)
	}
}

func TestDocRoutesAndLegacyRedirects(t *testing.T) {
	root, _, handler := setupTestSite(t)

	// /doc and /en/doc must serve doc.html and en/doc.html with 200 OK
	for _, tc := range []struct {
		urlPath, wantBody string
	}{
		{"/doc", "FR Documentation"},
		{"/en/doc", "EN Documentation"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live"+tc.urlPath, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Fatalf("GET %s got %d %q, want 200 containing %q", tc.urlPath, rec.Code, rec.Body.String(), tc.wantBody)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Remove fonctionnalites.html from temp dir to verify 301 redirect when obsolete file is absent
	if err := os.Remove(filepath.Join(root, "fonctionnalites.html")); err != nil {
		t.Fatal(err)
	}

	redirects := []struct {
		from, wantLocation string
	}{
		{"/fonctionnement", "/doc#fonctionnement"},
		{"/fonctionnement.html", "/doc#fonctionnement"},
		{"/fonctionnalites", "/doc#modules"},
		{"/docs", "/doc"},
		{"/en/how-it-works", "/en/doc#how-it-works"},
		{"/en/features", "/en/doc#modules"},
		{"/en/docs", "/en/doc"},
		{"/en/licensing", "/en/#pricing"},
	}
	for _, rd := range redirects {
		req := httptest.NewRequest(http.MethodGet, "http://vpn.mortier.live"+rd.from, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("GET %s got %d, want 301", rd.from, rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != rd.wantLocation {
			t.Fatalf("GET %s Location = %q, want %q", rd.from, loc, rd.wantLocation)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Verify /doc and /en/doc are normalized properly in /api/pulse analytics
	humanUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	for _, path := range []string{"/doc", "/en/doc"} {
		reqP := httptest.NewRequest(http.MethodPost, "http://vpn.mortier.live/api/pulse",
			strings.NewReader(`{"event":"page_view","path":"`+path+`","session_id":"sdoc"}`))
		reqP.Header.Set("Content-Type", "application/json")
		reqP.Header.Set("User-Agent", humanUA)
		reqP.Header.Set("CF-Connecting-IP", "198.51.100.77")
		recP := httptest.NewRecorder()
		handler.ServeHTTP(recP, reqP)
		if recP.Code != http.StatusNoContent {
			t.Fatalf("pulse %s got %d, want 204", path, recP.Code)
		}
	}

	reqM := httptest.NewRequest(http.MethodGet, "http://localhost:8080/metrics", nil)
	reqM.Host = "localhost:8080"
	recM := httptest.NewRecorder()
	handler.ServeHTTP(recM, reqM)
	metrics := recM.Body.String()
	for _, want := range []string{
		`vpn_site_page_views_total{page="/doc",lang="fr"} 1`,
		`vpn_site_page_views_total{page="/en/doc",lang="en"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("/metrics missing %q\nGot:\n%s", want, metrics)
		}
	}
}
