package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxPulseBodyBytes = 2048
	maxVisitors       = 50000
	visitorTTLSeconds = 86400
	maxReferrerKeys   = 64
	cspHeaderValue    = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)

var allowedEvents = map[string]struct{}{
	"page_view":        {},
	"plugin_toggle":    {},
	"simulator_change": {},
	"download_click":   {},
	"cta_contact":      {},
	"lang_switch":      {},
	"console_tab":      {},
}

var allowedPages = map[string]struct{}{
	"/":                 {},
	"/doc":              {},
	"/docs":             {},
	"/fonctionnalites":  {},
	"/fonctionnement":   {},
	"/licence":          {},
	"/changelog":        {},
	"/contact":          {},
	"/mentions-legales": {},
	"/en/":              {},
	"/en/doc":           {},
	"/en/docs":          {},
	"/en/features":      {},
	"/en/how-it-works":  {},
	"/en/license":       {},
	"/en/licensing":     {},
	"/en/changelog":     {},
	"/en/contact":       {},
}

var legacyRedirects = map[string]string{
	"/fonctionnement":  "/doc#fonctionnement",
	"/fonctionnalites": "/doc#modules",
	"/docs":            "/doc",
	"/en/how-it-works": "/en/doc#how-it-works",
	"/en/features":     "/en/doc#modules",
	"/en/docs":         "/en/doc",
	"/en/licensing":    "/en/#pricing",
}

func legacyRedirectTarget(rawPath string) (string, bool) {
	if strings.Contains(rawPath, "\x00") || strings.Contains(rawPath, "\\") {
		return "", false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", false
		}
	}
	p := path.Clean("/" + strings.TrimSpace(rawPath))
	p = strings.TrimSuffix(p, ".html")
	target, ok := legacyRedirects[p]
	return target, ok
}

var allowedPlugins = map[string]struct{}{
	"mvm-core":           {},
	"ext-support":        {},
	"ext-identity-fleet": {},
	"ext-shield-siem":    {},
	"ext-collab":         {},
	"infra-egress":       {},
	"infra-si-souverain": {},
	"admin-gui":          {},
	"remote-desktop":     {},
	"oidc-mdm":           {},
	"shield-ingress":     {},
	"app-fleet":          {},
	"egress-gw":          {},
	"p2p-chat-av":        {},
	"si-souverain":       {},
}

var allowedSimulatorUsages = map[string]struct{}{
	"perso": {},
	"pro":   {},
}

var allowedSimulatorBuckets = map[string]struct{}{
	"perso_free":          {},
	"pro_2_10":            {},
	"pro_11_50":           {},
	"pro_51_250":          {},
	"enterprise_250_plus": {},
}

var (
	prefixK3sPodSvc = netip.MustParsePrefix("10.42.0.0/15")
	prefixTailscale = netip.MustParsePrefix("100.64.0.0/10")
	prefixRFC1918A  = netip.MustParsePrefix("10.0.0.0/8")
	prefixRFC1918B  = netip.MustParsePrefix("172.16.0.0/12")
	prefixRFC1918C  = netip.MustParsePrefix("192.168.0.0/16")
	prefixULA       = netip.MustParsePrefix("fc00::/7")
)

type pulsePayload struct {
	Event     string `json:"event"`
	Path      string `json:"path"`
	SessionID string `json:"session_id"`
	Target    string `json:"target"`
	Referrer  string `json:"referrer"`
}

type webEventKey struct {
	Event, Device, OS string
}

type pageViewKey struct {
	Page, Lang string
}

type simKey struct {
	Usage, Bucket string
}

type downloadKey struct {
	Platform, Format string
}

type botCrawlKey struct {
	Bot, Target string
}

// Analytics stores privacy-preserving in-memory counters and a bounded 24h visitor window.
type Analytics struct {
	mu          sync.Mutex
	startedAt   time.Time
	nowFn       func() time.Time
	saltDay     string
	dailySalt   [32]byte
	visitors    map[[32]byte]int64
	webEvents   map[webEventKey]uint64
	pageViews   map[pageViewKey]uint64
	plugins     map[string]uint64
	simulators  map[simKey]uint64
	downloads   map[downloadKey]uint64
	botCrawls   map[botCrawlKey]uint64
	countries   map[string]uint64
	referrers   map[string]uint64
	referrerSet map[string]struct{}
}

func NewAnalytics() *Analytics {
	now := time.Now().UTC()
	a := &Analytics{
		startedAt:   now,
		nowFn:       func() time.Time { return time.Now().UTC() },
		visitors:    make(map[[32]byte]int64),
		webEvents:   make(map[webEventKey]uint64),
		pageViews:   make(map[pageViewKey]uint64),
		plugins:     make(map[string]uint64),
		simulators:  make(map[simKey]uint64),
		downloads:   make(map[downloadKey]uint64),
		botCrawls:   make(map[botCrawlKey]uint64),
		countries:   make(map[string]uint64),
		referrers:   make(map[string]uint64),
		referrerSet: make(map[string]struct{}),
	}
	a.rotateSaltLocked(now)
	return a
}

func (a *Analytics) rotateSaltLocked(now time.Time) {
	day := now.UTC().Format("2006-01-02")
	if day == a.saltDay {
		return
	}
	if _, err := rand.Read(a.dailySalt[:]); err != nil {
		// Fallback to timestamp entropy only if OS CSPRNG fails unexpectedly.
		sum := sha256.Sum256([]byte(now.UTC().Format(time.RFC3339Nano)))
		a.dailySalt = sum
	}
	a.saltDay = day
}

func (a *Analytics) purgeVisitorsLocked(nowUnix int64) {
	cutoff := nowUnix - visitorTTLSeconds
	for k, ts := range a.visitors {
		if ts < cutoff {
			delete(a.visitors, k)
		}
	}
}

func (a *Analytics) PurgeExpired() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowFn().UTC()
	a.rotateSaltLocked(now)
	a.purgeVisitorsLocked(now.Unix())
}

func (a *Analytics) recordVisitorLocked(clientIP, ua string, now time.Time) {
	a.rotateSaltLocked(now)
	nowUnix := now.Unix()
	a.purgeVisitorsLocked(nowUnix)

	mac := hmac.New(sha256.New, a.dailySalt[:])
	mac.Write([]byte(clientIP))
	mac.Write([]byte("|"))
	mac.Write([]byte(ua))
	var hash [32]byte
	copy(hash[:], mac.Sum(nil))

	if _, exists := a.visitors[hash]; !exists && len(a.visitors) >= maxVisitors {
		var oldestKey [32]byte
		var oldestTS int64
		first := true
		for k, ts := range a.visitors {
			if first || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
				first = false
			}
		}
		if !first {
			delete(a.visitors, oldestKey)
		}
	}
	a.visitors[hash] = nowUnix
}

func (a *Analytics) RecordPulse(p pulsePayload, clientIP, ua, cfCountry string) {
	if _, ok := allowedEvents[p.Event]; !ok {
		return
	}
	isBot, _, device, osName := ClassifyUA(ua)
	if isBot {
		return
	}

	now := a.nowFn().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()

	a.recordVisitorLocked(clientIP, ua, now)
	a.webEvents[webEventKey{Event: p.Event, Device: device, OS: osName}]++

	switch p.Event {
	case "page_view":
		page, lang := normalizePage(p.Path)
		a.pageViews[pageViewKey{Page: page, Lang: lang}]++
		country := resolveCountry(cfCountry, clientIP)
		a.countries[country]++
		ref := a.normalizeReferrerLocked(p.Referrer)
		a.referrers[ref]++
	case "plugin_toggle":
		plugin := strings.TrimSpace(p.Target)
		if _, ok := allowedPlugins[plugin]; ok {
			a.plugins[plugin]++
		}
	case "simulator_change":
		usage, bucket, ok := parseSimulatorTarget(p.Target)
		if ok {
			a.simulators[simKey{Usage: usage, Bucket: bucket}]++
		}
	}
}

func (a *Analytics) normalizeReferrerLocked(raw string) string {
	host := cleanReferrerHost(raw)
	if host == "direct" {
		return "direct"
	}
	if _, exists := a.referrerSet[host]; exists {
		return host
	}
	if len(a.referrerSet) < maxReferrerKeys {
		a.referrerSet[host] = struct{}{}
		return host
	}
	return "other"
}

func (a *Analytics) RecordBotCrawl(bot, target string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.botCrawls[botCrawlKey{Bot: bot, Target: target}]++
}

func (a *Analytics) RecordDownload(platform, format string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.downloads[downloadKey{Platform: platform, Format: format}]++
}

func (a *Analytics) UniqueVisitors24h() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowFn().UTC()
	a.purgeVisitorsLocked(now.Unix())
	return len(a.visitors)
}

func (a *Analytics) RenderPrometheus() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowFn().UTC()
	a.purgeVisitorsLocked(now.Unix())

	var b strings.Builder
	b.WriteString("# HELP vpn_site_unique_visitors_24h Estimated unique human visitors in the last 24h (salted daily HMAC in RAM).\n")
	b.WriteString("# TYPE vpn_site_unique_visitors_24h gauge\n")
	fmt.Fprintf(&b, "vpn_site_unique_visitors_24h %d\n", len(a.visitors))

	b.WriteString("# HELP vpn_site_web_events_total Total human client events received by /api/pulse.\n")
	b.WriteString("# TYPE vpn_site_web_events_total counter\n")
	evKeys := make([]webEventKey, 0, len(a.webEvents))
	for k := range a.webEvents {
		evKeys = append(evKeys, k)
	}
	sort.Slice(evKeys, func(i, j int) bool {
		if evKeys[i].Event != evKeys[j].Event {
			return evKeys[i].Event < evKeys[j].Event
		}
		if evKeys[i].Device != evKeys[j].Device {
			return evKeys[i].Device < evKeys[j].Device
		}
		return evKeys[i].OS < evKeys[j].OS
	})
	for _, k := range evKeys {
		fmt.Fprintf(&b, "vpn_site_web_events_total{event=%q,device=%q,os=%q} %d\n",
			promLabel(k.Event), promLabel(k.Device), promLabel(k.OS), a.webEvents[k])
	}

	b.WriteString("# HELP vpn_site_page_views_total Total normalized page views by canonical route and language.\n")
	b.WriteString("# TYPE vpn_site_page_views_total counter\n")
	pvKeys := make([]pageViewKey, 0, len(a.pageViews))
	for k := range a.pageViews {
		pvKeys = append(pvKeys, k)
	}
	sort.Slice(pvKeys, func(i, j int) bool {
		if pvKeys[i].Page != pvKeys[j].Page {
			return pvKeys[i].Page < pvKeys[j].Page
		}
		return pvKeys[i].Lang < pvKeys[j].Lang
	})
	for _, k := range pvKeys {
		fmt.Fprintf(&b, "vpn_site_page_views_total{page=%q,lang=%q} %d\n",
			promLabel(k.Page), promLabel(k.Lang), a.pageViews[k])
	}

	b.WriteString("# HELP vpn_site_plugin_toggles_total Total modular Rust plug-in toggles in the configurator.\n")
	b.WriteString("# TYPE vpn_site_plugin_toggles_total counter\n")
	plugKeys := make([]string, 0, len(a.plugins))
	for k := range a.plugins {
		plugKeys = append(plugKeys, k)
	}
	sort.Strings(plugKeys)
	for _, k := range plugKeys {
		fmt.Fprintf(&b, "vpn_site_plugin_toggles_total{plugin=%q} %d\n", promLabel(k), a.plugins[k])
	}

	b.WriteString("# HELP vpn_site_simulator_runs_total Total fleet pricing simulator interactions by usage and size bucket.\n")
	b.WriteString("# TYPE vpn_site_simulator_runs_total counter\n")
	simKeys := make([]simKey, 0, len(a.simulators))
	for k := range a.simulators {
		simKeys = append(simKeys, k)
	}
	sort.Slice(simKeys, func(i, j int) bool {
		if simKeys[i].Usage != simKeys[j].Usage {
			return simKeys[i].Usage < simKeys[j].Usage
		}
		return simKeys[i].Bucket < simKeys[j].Bucket
	})
	for _, k := range simKeys {
		fmt.Fprintf(&b, "vpn_site_simulator_runs_total{usage=%q,bucket=%q} %d\n",
			promLabel(k.Usage), promLabel(k.Bucket), a.simulators[k])
	}

	b.WriteString("# HELP vpn_site_downloads_total Total installer and binary package downloads.\n")
	b.WriteString("# TYPE vpn_site_downloads_total counter\n")
	dlKeys := make([]downloadKey, 0, len(a.downloads))
	for k := range a.downloads {
		dlKeys = append(dlKeys, k)
	}
	sort.Slice(dlKeys, func(i, j int) bool {
		if dlKeys[i].Platform != dlKeys[j].Platform {
			return dlKeys[i].Platform < dlKeys[j].Platform
		}
		return dlKeys[i].Format < dlKeys[j].Format
	})
	for _, k := range dlKeys {
		fmt.Fprintf(&b, "vpn_site_downloads_total{platform=%q,format=%q} %d\n",
			promLabel(k.Platform), promLabel(k.Format), a.downloads[k])
	}

	b.WriteString("# HELP vpn_site_seo_bot_crawls_total Total server-detected search engine and AI crawler requests.\n")
	b.WriteString("# TYPE vpn_site_seo_bot_crawls_total counter\n")
	botKeys := make([]botCrawlKey, 0, len(a.botCrawls))
	for k := range a.botCrawls {
		botKeys = append(botKeys, k)
	}
	sort.Slice(botKeys, func(i, j int) bool {
		if botKeys[i].Bot != botKeys[j].Bot {
			return botKeys[i].Bot < botKeys[j].Bot
		}
		return botKeys[i].Target < botKeys[j].Target
	})
	for _, k := range botKeys {
		fmt.Fprintf(&b, "vpn_site_seo_bot_crawls_total{bot=%q,target=%q} %d\n",
			promLabel(k.Bot), promLabel(k.Target), a.botCrawls[k])
	}

	b.WriteString("# HELP vpn_site_countries_total Total human page views by country code.\n")
	b.WriteString("# TYPE vpn_site_countries_total counter\n")
	cKeys := make([]string, 0, len(a.countries))
	for k := range a.countries {
		cKeys = append(cKeys, k)
	}
	sort.Strings(cKeys)
	for _, k := range cKeys {
		fmt.Fprintf(&b, "vpn_site_countries_total{country=%q} %d\n", promLabel(k), a.countries[k])
	}

	b.WriteString("# HELP vpn_site_referrers_total Total human page views by cleaned external referrer host.\n")
	b.WriteString("# TYPE vpn_site_referrers_total counter\n")
	rKeys := make([]string, 0, len(a.referrers))
	for k := range a.referrers {
		rKeys = append(rKeys, k)
	}
	sort.Strings(rKeys)
	for _, k := range rKeys {
		fmt.Fprintf(&b, "vpn_site_referrers_total{referrer=%q} %d\n", promLabel(k), a.referrers[k])
	}

	return b.String()
}

type statsSnapshot struct {
	UniqueVisitors24h int               `json:"unique_visitors_24h"`
	UptimeSeconds     int64             `json:"uptime_seconds"`
	WebEvents         map[string]uint64 `json:"web_events"`
	PageViews         map[string]uint64 `json:"page_views"`
	PluginToggles     map[string]uint64 `json:"plugin_toggles"`
	SimulatorRuns     map[string]uint64 `json:"simulator_runs"`
	Downloads         map[string]uint64 `json:"downloads"`
	SEOBotCrawls      map[string]uint64 `json:"seo_bot_crawls"`
	Countries         map[string]uint64 `json:"countries"`
	Referrers         map[string]uint64 `json:"referrers"`
}

func (a *Analytics) Snapshot() statsSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowFn().UTC()
	a.purgeVisitorsLocked(now.Unix())

	out := statsSnapshot{
		UniqueVisitors24h: len(a.visitors),
		UptimeSeconds:     int64(now.Sub(a.startedAt).Seconds()),
		WebEvents:         make(map[string]uint64, len(a.webEvents)),
		PageViews:         make(map[string]uint64, len(a.pageViews)),
		PluginToggles:     make(map[string]uint64, len(a.plugins)),
		SimulatorRuns:     make(map[string]uint64, len(a.simulators)),
		Downloads:         make(map[string]uint64, len(a.downloads)),
		SEOBotCrawls:      make(map[string]uint64, len(a.botCrawls)),
		Countries:         make(map[string]uint64, len(a.countries)),
		Referrers:         make(map[string]uint64, len(a.referrers)),
	}
	for k, v := range a.webEvents {
		out.WebEvents[k.Event+"|"+k.Device+"|"+k.OS] = v
	}
	for k, v := range a.pageViews {
		out.PageViews[k.Lang+":"+k.Page] = v
	}
	for k, v := range a.plugins {
		out.PluginToggles[k] = v
	}
	for k, v := range a.simulators {
		out.SimulatorRuns[k.Usage+":"+k.Bucket] = v
	}
	for k, v := range a.downloads {
		out.Downloads[k.Platform+":"+k.Format] = v
	}
	for k, v := range a.botCrawls {
		out.SEOBotCrawls[k.Bot+":"+k.Target] = v
	}
	for k, v := range a.countries {
		out.Countries[k] = v
	}
	for k, v := range a.referrers {
		out.Referrers[k] = v
	}
	return out
}

func promLabel(v string) string {
	// fmt %q already escapes \, ", \n, etc.; strip control bytes first to keep labels clean.
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

// ClassifyUA identifies bots/crawlers vs human devices and OS families.
func ClassifyUA(ua string) (isBot bool, botName, device, osName string) {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return false, "", "desktop", "Other"
	}

	switch {
	case strings.Contains(low, "gptbot") || strings.Contains(low, "oai-searchbot") || strings.Contains(low, "chatgpt-user"):
		return true, "gptbot", "desktop", "Other"
	case strings.Contains(low, "claudebot") || strings.Contains(low, "claude-web") || strings.Contains(low, "anthropic-ai"):
		return true, "claudebot", "desktop", "Other"
	case strings.Contains(low, "perplexitybot") || strings.Contains(low, "perplexity-user"):
		return true, "perplexitybot", "desktop", "Other"
	case strings.Contains(low, "googlebot") || strings.Contains(low, "google-inspectiontool") || strings.Contains(low, "googleother") || strings.Contains(low, "adsbot-google"):
		return true, "googlebot", "desktop", "Other"
	case strings.Contains(low, "bingbot") || strings.Contains(low, "msnbot") || strings.Contains(low, "bingpreview") || strings.Contains(low, "adidxbot"):
		return true, "bingbot", "desktop", "Other"
	case strings.Contains(low, "duckduckbot") || strings.Contains(low, "duckduckgo-favicons-bot"):
		return true, "duckduckbot", "desktop", "Other"
	case strings.Contains(low, "applebot"):
		return true, "applebot", "desktop", "Other"
	case strings.Contains(low, "facebookexternalhit") || strings.Contains(low, "facebot") ||
		strings.Contains(low, "twitterbot") || strings.Contains(low, "linkedinbot") ||
		strings.Contains(low, "slackbot") || strings.Contains(low, "discordbot") ||
		strings.Contains(low, "whatsapp") || strings.Contains(low, "telegrambot") ||
		strings.Contains(low, "mastodon") || strings.Contains(low, "bluesky"):
		return true, "social_preview", "desktop", "Other"
	}

	genericBots := []string{
		"bot", "crawler", "spider", "slurp", "ahrefs", "semrush", "mj12",
		"yandex", "baidu", "bytespider", "petalbot", "ccbot", "amazonbot",
		"meta-externalagent", "headlesschrome", "scrapy", "curl/", "wget/",
		"python-requests", "go-http-client",
	}
	for _, marker := range genericBots {
		if strings.Contains(low, marker) {
			return true, "other_bot", "desktop", "Other"
		}
	}

	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipod"):
		osName = "iOS"
	case strings.Contains(low, "ipad"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "macintosh") || strings.Contains(low, "mac os x") || strings.Contains(low, "darwin"):
		osName = "macOS"
	case strings.Contains(low, "linux") || strings.Contains(low, "x11"):
		osName = "Linux"
	default:
		osName = "Other"
	}

	switch {
	case strings.Contains(low, "ipad") || strings.Contains(low, "tablet") || strings.Contains(low, "playbook") || strings.Contains(low, "silk"):
		device = "tablet"
	case strings.Contains(low, "android") && !strings.Contains(low, "mobile"):
		device = "tablet"
	case strings.Contains(low, "mobi") || strings.Contains(low, "iphone") || strings.Contains(low, "ipod") || strings.Contains(low, "windows phone") || strings.Contains(low, "blackberry"):
		device = "mobile"
	default:
		device = "desktop"
	}

	return false, "", device, osName
}

// IsPrivateAdminRequest strictly blocks public/Cloudflare requests from /metrics and /api/stats.
func IsPrivateAdminRequest(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != "" {
		return false
	}
	if !isAllowedAdminHost(r.Host) {
		return false
	}
	if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
		for _, part := range strings.Split(xfh, ",") {
			if !isAllowedAdminHost(part) {
				return false
			}
		}
	}
	return true
}

func isAllowedAdminHost(raw string) bool {
	host := stripHostPort(raw)
	if host == "" || host == "vpn.mortier.live" {
		return false
	}
	switch host {
	case "localhost", "127.0.0.1", "::1", "vpn-mesh-site", "vpn-mesh-site-service":
		return true
	}
	for _, suffix := range []string{
		".cluster.local",
		".svc",
		".priv.example.internal",
		".lab.example.internal",
		".ops.example.internal",
	} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isPrivateOrMeshIP(addr)
	}
	return false
}

func stripHostPort(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			return strings.Trim(h, "[]")
		}
		return strings.Trim(s, "[]")
	}
	if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			return h
		}
	}
	return s
}

func isPrivateOrMeshIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		prefixRFC1918A.Contains(addr) ||
		prefixRFC1918B.Contains(addr) ||
		prefixRFC1918C.Contains(addr) ||
		prefixK3sPodSvc.Contains(addr) ||
		prefixTailscale.Contains(addr) ||
		prefixULA.Contains(addr)
}

func extractClientIP(r *http.Request) string {
	for _, hdr := range []string{"CF-Connecting-IP", "X-Real-IP"} {
		if val := strings.TrimSpace(r.Header.Get(hdr)); val != "" {
			if addr, err := netip.ParseAddr(val); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if addr, err := netip.ParseAddr(first); err == nil {
			return addr.Unmap().String()
		}
	}
	host := stripHostPort(r.RemoteAddr)
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func resolveCountry(cfCountry, clientIP string) string {
	code := strings.ToUpper(strings.TrimSpace(cfCountry))
	if len(code) >= 2 && len(code) <= 3 && code != "XX" && code != "T1" {
		valid := true
		for i := 0; i < len(code); i++ {
			if code[i] < 'A' || code[i] > 'Z' {
				valid = false
				break
			}
		}
		if valid {
			return code
		}
	}
	if addr, err := netip.ParseAddr(clientIP); err == nil && isPrivateOrMeshIP(addr) {
		return "LAN"
	}
	return "FR"
}

func cleanReferrerHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "direct"
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "direct"
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	host = strings.TrimPrefix(host, "www.")
	if host == "" || host == "vpn.mortier.live" || host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost") {
		return "direct"
	}
	if len(host) > 128 {
		return "other"
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "other"
		}
	}
	return host
}

func normalizePage(rawPath string) (page, lang string) {
	p := strings.TrimSpace(rawPath)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	hasTrailingSlash := strings.HasSuffix(p, "/")
	cleaned := path.Clean(p)
	if hasTrailingSlash && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	switch cleaned {
	case "/index.html":
		cleaned = "/"
	case "/en", "/en/index.html":
		cleaned = "/en/"
	default:
		cleaned = strings.TrimSuffix(cleaned, ".html")
	}

	if _, ok := allowedPages[cleaned]; !ok {
		if strings.HasPrefix(cleaned, "/en/") {
			return "/other", "en"
		}
		return "/other", "fr"
	}
	if strings.HasPrefix(cleaned, "/en/") {
		return cleaned, "en"
	}
	return cleaned, "fr"
}

func parseSimulatorTarget(target string) (usage, bucket string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(target), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	usage, bucket = parts[0], parts[1]
	if _, uOK := allowedSimulatorUsages[usage]; !uOK {
		return "", "", false
	}
	if _, bOK := allowedSimulatorBuckets[bucket]; !bOK {
		return "", "", false
	}
	return usage, bucket, true
}

func classifyDownload(urlPath string) (platform, format string, ok bool) {
	if urlPath == "/install.sh" {
		return "linux", "install_sh", true
	}
	if !strings.HasPrefix(urlPath, "/downloads/") {
		return "", "", false
	}
	name := path.Base(urlPath)
	if name == "latest.json" || name == "SHA256SUMS" || name == "." || name == "/" {
		return "", "", false
	}
	low := strings.ToLower(name)
	switch {
	case strings.HasSuffix(low, ".cdx.json") || strings.Contains(low, "sbom"):
		return "all", "sbom", true
	case strings.HasSuffix(low, ".exe"):
		return "windows", "exe", true
	case strings.HasSuffix(low, ".zip"):
		return "windows", "zip", true
	case strings.HasSuffix(low, ".deb"):
		return "linux", "deb", true
	case strings.HasSuffix(low, ".rpm"):
		return "linux", "rpm", true
	case strings.HasSuffix(low, ".pkg.tar.zst"):
		return "linux", "pkg_tar_zst", true
	case strings.HasSuffix(low, ".tar.gz"):
		return "linux", "tar_gz", true
	case strings.HasSuffix(low, ".dmg"):
		return "macos", "dmg", true
	case strings.HasSuffix(low, ".apk"):
		return "android", "apk", true
	default:
		return "all", "other", true
	}
}

func classifySEOTarget(urlPath, resolvedRel string) (target string, ok bool) {
	switch urlPath {
	case "/llms.txt":
		return "llms_txt", true
	case "/sitemap.xml":
		return "sitemap_xml", true
	case "/robots.txt":
		return "robots_txt", true
	case "/.well-known/security.txt":
		return "security_txt", true
	}
	if strings.HasSuffix(strings.ToLower(resolvedRel), ".html") {
		return "html", true
	}
	return "", false
}

type siteServer struct {
	rootAbs   string
	analytics *Analytics
}

func newSiteServer(root string, analytics *Analytics) (*siteServer, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &siteServer{
		rootAbs:   abs,
		analytics: analytics,
	}, nil
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", cspHeaderValue)
}

func (s *siteServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)

	switch r.URL.Path {
	case "/sante":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
		return

	case "/api/pulse":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handlePulse(w, r)
		return

	case "/metrics":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !IsPrivateAdminRequest(r) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, s.analytics.RenderPrometheus())
		}
		return

	case "/api/stats":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !IsPrivateAdminRequest(r) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(s.analytics.Snapshot())
		}
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.serveStatic(w, r)
}

func (s *siteServer) handlePulse(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPulseBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	var p pulsePayload
	if err := json.Unmarshal(body, &p); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	s.analytics.RecordPulse(p, extractClientIP(r), r.UserAgent(), r.Header.Get("CF-IPCountry"))
	w.WriteHeader(http.StatusNoContent)
}

func (s *siteServer) resolveStaticFile(reqPath string) (fullPath string, relPath string, ok bool) {
	// Reject raw traversal tokens before cleaning.
	if strings.Contains(reqPath, "\x00") || strings.Contains(reqPath, "\\") {
		return "", "", false
	}
	for _, seg := range strings.Split(reqPath, "/") {
		if seg == ".." {
			return "", "", false
		}
	}

	clean := path.Clean("/" + reqPath)
	candidates := []string{}
	if clean == "/" {
		candidates = append(candidates, "index.html")
	} else {
		rel := strings.TrimPrefix(clean, "/")
		candidates = append(candidates, rel, rel+".html", path.Join(rel, "index.html"))
	}

	for _, cand := range candidates {
		joined := filepath.Join(s.rootAbs, filepath.FromSlash(cand))
		relCheck, err := filepath.Rel(s.rootAbs, joined)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			continue
		}
		info, err := os.Stat(joined)
		if err == nil && !info.IsDir() {
			return joined, filepath.ToSlash(relCheck), true
		}
	}
	return "", "", false
}

func contentTypeFor(relPath string) string {
	low := strings.ToLower(relPath)
	switch {
	case strings.HasSuffix(low, ".cdx.json"):
		return "application/json; charset=utf-8"
	case low == "llms.txt", low == ".well-known/security.txt", low == "install.sh", low == "downloads/sha256sums":
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(low, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(low, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(low, ".js"):
		return "application/javascript; charset=utf-8"
	case strings.HasSuffix(low, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(low, ".xml"):
		return "application/xml; charset=utf-8"
	case strings.HasSuffix(low, ".json"):
		return "application/json; charset=utf-8"
	case strings.HasSuffix(low, ".txt"):
		return "text/plain; charset=utf-8"
	default:
		return ""
	}
}

func isGzipEligible(relPath string) bool {
	low := strings.ToLower(relPath)
	for _, ext := range []string{".html", ".css", ".js", ".svg", ".xml", ".txt", ".json"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if strings.EqualFold(enc, "gzip") {
			return true
		}
	}
	return false
}

func (s *siteServer) serveStatic(w http.ResponseWriter, r *http.Request) {
	urlPath := path.Clean("/" + r.URL.Path)
	if strings.HasSuffix(r.URL.Path, "/") && urlPath != "/" {
		urlPath += "/"
	}

	fullPath, relPath, ok := s.resolveStaticFile(r.URL.Path)
	if !ok {
		if target, redir := legacyRedirectTarget(r.URL.Path); redir {
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
		return
	}

	switch urlPath {
	case "/install.sh", "/downloads/latest.json", "/downloads/SHA256SUMS":
		w.Header().Set("Cache-Control", "no-cache")
	default:
		if strings.HasPrefix(urlPath, "/downloads/") {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		}
	}

	if ct := contentTypeFor(relPath); ct != "" {
		w.Header().Set("Content-Type", ct)
	}

	if r.Method == http.MethodGet {
		if target, isSEO := classifySEOTarget(urlPath, relPath); isSEO {
			if isBot, botName, _, _ := ClassifyUA(r.UserAgent()); isBot {
				s.analytics.RecordBotCrawl(botName, target)
			}
		}
		if platform, format, isDL := classifyDownload(urlPath); isDL {
			s.analytics.RecordDownload(platform, format)
		}
	}

	f, err := os.Open(fullPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodGet && r.Header.Get("Range") == "" && isGzipEligible(relPath) && acceptsGzip(r) {
		raw, err := io.ReadAll(f)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(raw); err != nil {
			http.Error(w, "compress error", http.StatusInternalServerError)
			return
		}
		if err := gz.Close(); err != nil {
			http.Error(w, "compress error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}

	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func main() {
	rootDir := flag.String("root", "/usr/share/nginx/html", "Static site root directory")
	listenAddr := flag.String("addr", ":8080", "HTTP listen address")
	flag.Parse()

	analytics := NewAnalytics()
	srvHandler, err := newSiteServer(*rootDir, analytics)
	if err != nil {
		log.Fatalf("invalid root directory %q: %v", *rootDir, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				analytics.PurgeExpired()
			}
		}
	}()

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("vpn-site-server listening on %s (root=%s)", *listenAddr, srvHandler.rootAbs)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
