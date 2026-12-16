package rikkaguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return abs
}

func TestBrainLoaderAndSymlinkContainment(t *testing.T) {
	root := repoRoot(t)
	for _, agent := range []string{"stress", "va", "pentest", "analyst"} {
		prompt, err := AssembleSystemPrompt(root, agent, "rikka")
		if err != nil {
			t.Fatalf("AssembleSystemPrompt(%s): %v", agent, err)
		}
		if len(prompt) < 1500 || strings.HasPrefix(prompt, "---") {
			t.Fatalf("unexpected prompt shape for %s (len=%d)", agent, len(prompt))
		}
	}

	// Symlink escape must fail closed
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside.md")
	if err := os.WriteFile(outside, []byte("---\nname: evil\n---\nEVIL"), 0o600); err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(tmp, "proj")
	soulDir := filepath.Join(proj, ".agents", "souls", "rikka", "va")
	if err := os.MkdirAll(soulDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(soulDir, "SOUL.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := AssembleSystemPrompt(proj, "va", "rikka"); err == nil {
		t.Fatal("expected symlink containment error, got nil")
	}
}

func TestNonGlobalIPRegistryParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "non-global-ip-ranges.json"))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		IPv4 []string `json:"ipv4"`
		IPv6 []string `json:"ipv6"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	for _, cidr := range append(reg.IPv4, reg.IPv6...) {
		pfx := netip.MustParsePrefix(cidr)
		if !IsNonGlobalIP(pfx.Addr().String()) {
			t.Errorf("Go must block network addr %s from %s", pfx.Addr().String(), cidr)
		}
	}
	for _, okIP := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsNonGlobalIP(okIP) {
			t.Errorf("Go must allow public IP %s", okIP)
		}
	}
}

func TestRequestPolicyAndPathBoundaryVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "ip-request-test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			ID           string   `json:"id"`
			Method       string   `json:"method"`
			URL          string   `json:"url"`
			AllowedHosts []string `json:"allowed_hosts"`
			AllowedPorts []int    `json:"allowed_ports"`
			AllowPrivate bool     `json:"allow_private"`
			ExpectValid  bool     `json:"expect_valid"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, vec := range doc.Vectors {
		_, ok := ValidateReadOnlyRequest(vec.Method, vec.URL, vec.AllowedHosts, vec.AllowPrivate, vec.AllowedPorts, false)
		if ok != vec.ExpectValid {
			t.Errorf("vector %s: got %v, want %v", vec.ID, ok, vec.ExpectValid)
		}
	}

	pathCases := map[string]bool{
		"/api":           true,
		"/api/":          true,
		"/api/users":     true,
		"/apix":          false,
		"/api-evil":      false,
		"/apix/internal": false,
	}
	for p, want := range pathCases {
		_, got := SanitizeReadOnlyPath(p, []string{"/api"})
		if got != want {
			t.Errorf("path prefix %s: got %v, want %v", p, got, want)
		}
	}
	if got, ok := SanitizeReadOnlyPath("/koneksi.php~", nil); !ok || got != "/koneksi.php~" {
		t.Errorf("expected tilde backup path allowed, got (%q, %v)", got, ok)
	}
}

func TestPostureVectorsParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "posture-test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			ID    string `json:"id"`
			Input struct {
				RootReachable bool                `json:"root_reachable"`
				DomainChecks  map[string][]string `json:"domain_checks"`
				Flags         map[string]bool     `json:"flags"`
				Findings      []PostureFinding    `json:"findings"`
			} `json:"input"`
			Expected struct {
				OverallScore      *float64 `json:"overall_score"`
				Grade             string   `json:"grade"`
				HardCapIDs        []string `json:"hard_cap_ids"`
				Coverage          float64  `json:"coverage"`
				UnassessedDomains []string `json:"unassessed_domains"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, vec := range doc.Vectors {
		got := CalculatePostureScore(vec.Input.DomainChecks, vec.Input.RootReachable, vec.Input.Flags, vec.Input.Findings)
		if got.Coverage != vec.Expected.Coverage {
			t.Errorf("%s coverage: got %v, want %v", vec.ID, got.Coverage, vec.Expected.Coverage)
		}
		if got.Grade != vec.Expected.Grade {
			t.Errorf("%s grade: got %q, want %q", vec.ID, got.Grade, vec.Expected.Grade)
		}
		if (got.OverallScore == nil) != (vec.Expected.OverallScore == nil) {
			t.Errorf("%s score nil mismatch: got %v, want %v", vec.ID, got.OverallScore, vec.Expected.OverallScore)
		} else if got.OverallScore != nil && *got.OverallScore != *vec.Expected.OverallScore {
			t.Errorf("%s score: got %v, want %v", vec.ID, *got.OverallScore, *vec.Expected.OverallScore)
		}
		gotCaps := make([]string, 0, len(got.TriggeredHardCaps))
		for _, c := range got.TriggeredHardCaps {
			gotCaps = append(gotCaps, c.CapID)
		}
		if strings.Join(gotCaps, ",") != strings.Join(vec.Expected.HardCapIDs, ",") {
			t.Errorf("%s caps: got %v, want %v", vec.ID, gotCaps, vec.Expected.HardCapIDs)
		}
		if strings.Join(got.UnassessedDomains, ",") != strings.Join(vec.Expected.UnassessedDomains, ",") {
			t.Errorf("%s unassessed: got %v, want %v", vec.ID, got.UnassessedDomains, vec.Expected.UnassessedDomains)
		}
	}
}

func TestScopeVectorsParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "scope-test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Now     string `json:"now"`
		Vectors []struct {
			ID      string         `json:"id"`
			Scope   map[string]any `json:"scope"`
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Expected struct {
				ScopeValid     bool `json:"scope_valid"`
				RequestAllowed bool `json:"request_allowed"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, vec := range doc.Vectors {
		errs := ValidateScope(vec.Scope, doc.Now)
		if (len(errs) == 0) != vec.Expected.ScopeValid {
			t.Errorf("%s scope_valid: errs=%v want %v", vec.ID, errs, vec.Expected.ScopeValid)
		}
		_, allowed := ScopeAllowsRequest(vec.Scope, vec.Request.Method, vec.Request.URL, doc.Now, false)
		if allowed != vec.Expected.RequestAllowed {
			t.Errorf("%s request_allowed: got %v want %v", vec.ID, allowed, vec.Expected.RequestAllowed)
		}
	}
}

func TestSoft200AndTelemetryAndSarifParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "soft200-test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		RootHTML string           `json:"root_html"`
		Canaries []CanaryResponse `json:"canaries"`
		Vectors  []struct {
			ID                    string         `json:"id"`
			ExpectNonHTML         bool           `json:"expect_non_html"`
			ExpectedFalsePositive bool           `json:"expected_false_positive"`
			Response              CanaryResponse `json:"response"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bl := BuildSoft404Baseline(doc.Canaries, doc.RootHTML)
	if bl.CanariesHTTP200 != 1 {
		t.Fatalf("expected 1 HTTP 200 canary, got %d", bl.CanariesHTTP200)
	}
	for _, v := range doc.Vectors {
		got := IsSoft200FalsePositive(v.Response, bl, v.ExpectNonHTML)
		if got != v.ExpectedFalsePositive {
			t.Errorf("soft200 %s: got %v, want %v", v.ID, got, v.ExpectedFalsePositive)
		}
	}

	// Telemetry byte-cap & anchored sensitive key preservation
	wrapped, err := WrapUntrustedTelemetry(map[string]any{
		"utf8":               strings.Repeat("六花🔒漢字", 300),
		"session_id_rotated": false,
		"cookie_flags":       map[string]any{"httponly": true},
		"csrf_token":         "secret-csrf-xyz",
	}, 400, 2000, "nonceGo99")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wrapped, "<untrusted_target_telemetry_nonceGo99>\n") {
		t.Fatalf("missing session nonce tag")
	}
	inner := strings.TrimPrefix(wrapped, "<untrusted_target_telemetry_nonceGo99>\n")
	inner = strings.TrimSuffix(inner, "\n</untrusted_target_telemetry_nonceGo99>")
	if len([]byte(inner)) > 400 {
		t.Fatalf("telemetry exceeded 400 byte cap: got %d bytes", len([]byte(inner)))
	}
	if strings.Contains(inner, "secret-csrf-xyz") {
		t.Fatalf("secret leaked in wrapped telemetry")
	}

	// SARIF export with White-Box witness
	sum := sha256.Sum256([]byte("SELECT * FROM t"))
	sarif := ExportSarif([]map[string]any{
		{
			"finding_id":     "WB-GO-001",
			"title":          "Unsanitized SQL query",
			"severity":       "Critical",
			"cvss_v31_score": 9.8,
			"cwe_id":         "CWE-89",
			"control_id":     "WSTG-INPV-05",
			"evidence_state": "verified",
			"confidence":     "High",
			"whitebox_witness": map[string]any{
				"commit_sha":         "0ab70b2",
				"file_path":          "cmd/api/handler.go",
				"line_start":         42,
				"line_end":           44,
				"guard_status":       "absent",
				"snippet_hash_sha256": hex.EncodeToString(sum[:]),
			},
			"remediation": "Use parameterized database/sql queries.",
		},
	}, "Rikka", PolicyVersion, "https://api.example")
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}

func TestAtomicSecureTransportIntegration(t *testing.T) {
	// Real local HTTP socket test verifying RK-N01 / RK-N02 in Go
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-imds" {
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("status=ok password=SuperSecretLive999 token=sk_live_" + "51H8bCdEfGhIjKlMnOpQrStUv"))
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	// Hostile ambient HTTP_PROXY must be completely ignored by Transport{Proxy: nil}
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("http_proxy", "http://127.0.0.1:9")

	nowISO := "2026-12-16T08:00:00Z"
	baseScope := map[string]any{
		"scope_id":              "SCOPE-GO-NET",
		"roe_reference":         "ROE-GO-2026",
		"authorized_by":         "Security Lead",
		"valid_from":            "2026-12-16T00:00:00Z",
		"valid_until":           "2026-12-17T00:00:00Z",
		"environment":           "Staging",
		"probing_mode":          "active_readonly",
		"authorized_hosts":      []string{"127.0.0.1"},
		"allowed_ports":         []int{port},
		"follow_redirects":      false,
		"allow_private_targets": false,
	}
	privScope := make(map[string]any, len(baseScope))
	for k, v := range baseScope {
		privScope[k] = v
	}
	privScope["allow_private_targets"] = true

	// 1. Default private target blocked
	if _, ok := ExecuteScopedReadOnlyRequest(baseScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, nil); ok {
		t.Fatal("Go transport must block loopback when allow_private_targets=false")
	}

	// 2. Authorized loopback succeeds with pinned IP, proxy ignored, secrets redacted, dual hashes distinct
	resOK, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, nil)
	if !ok || resOK == nil {
		t.Fatal("Go transport expected authorized 200 response")
	}
	if resOK.StatusCode != 200 || resOK.PinnedIP != "127.0.0.1" || resOK.FollowedRedirect {
		t.Fatalf("unexpected 200 response metadata: %+v", resOK)
	}
	if strings.Contains(resOK.RedactedBody, "SuperSecretLive999") || resOK.RawSHA256 == resOK.RedactedSHA256 {
		t.Fatalf("Go dual-hash redaction failed: raw=%s red=%s body=%s", resOK.RawSHA256, resOK.RedactedSHA256, resOK.RedactedBody)
	}

	// 3. 302 redirect to IMDS must NEVER be followed
	resRedir, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/redirect-imds", 5*time.Second, 65536, nowISO, nil)
	if !ok || resRedir == nil {
		t.Fatal("Go transport expected raw 302 response")
	}
	if resRedir.StatusCode != 302 || resRedir.FollowedRedirect || resRedir.Headers["location"] != "http://169.254.169.254/latest/meta-data" {
		t.Fatalf("Go redirect enforcement failed: %+v", resRedir)
	}
}
