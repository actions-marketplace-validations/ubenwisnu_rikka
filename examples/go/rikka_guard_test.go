package rikkaguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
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

func TestRedactionTestVectorsParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "standards", "redaction-test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			ID             string         `json:"id"`
			Input          map[string]any `json:"input"`
			MustRedactKeys []string       `json:"must_redact_keys"`
			MustNotContain []string       `json:"must_not_contain"`
			MustPreserve   map[string]any `json:"must_preserve"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, vec := range doc.Vectors {
		out := SanitizeStructure(vec.Input, 4096, 12, 0, 50, 60).(map[string]any)
		outJSON, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		outStr := string(outJSON)
		for _, k := range vec.MustRedactKeys {
			if out[k] != "[REDACTED]" {
				t.Errorf("%s key %s expected [REDACTED], got %#v", vec.ID, k, out[k])
			}
		}
		for _, leak := range vec.MustNotContain {
			if strings.Contains(outStr, leak) {
				t.Errorf("%s leaked forbidden value %q in %s", vec.ID, leak, outStr)
			}
		}
		for pk, pv := range vec.MustPreserve {
			if out[pk] != pv {
				t.Errorf("%s preserve key %s: got %#v want %#v", vec.ID, pk, out[pk], pv)
			}
		}
	}
}

func TestAtomicSecureTransportIntegration(t *testing.T) {
	// Real local HTTP socket test verifying RK-N01 / RK-N02 / RK-N04 / RK-N05 in Go
	var seenAcceptEncoding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAcceptEncoding = r.Header.Get("Accept-Encoding")
		if r.URL.Path == "/redirect-imds" {
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Path == "/slow-drip" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < 8; i++ {
				_, _ = w.Write([]byte("x"))
				if flusher != nil {
					flusher.Flush()
				}
				time.Sleep(120 * time.Millisecond)
			}
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("host=" + r.Host + " password=SuperSecretLive999 token=sk_live_" + "51H8bCdEfGhIjKlMnOpQrStUv"))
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
		"authorized_hosts":      []string{"127.0.0.1", "rebind.rikka.test"},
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

	// 2. Authorized loopback succeeds with pinned IP, proxy ignored, no auto gzip, secrets redacted
	resOK, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, nil)
	if !ok || resOK == nil {
		t.Fatal("Go transport expected authorized 200 response")
	}
	if resOK.StatusCode != 200 || resOK.PinnedIP != "127.0.0.1" || resOK.FollowedRedirect {
		t.Fatalf("unexpected 200 response metadata: %+v", resOK)
	}
	if seenAcceptEncoding != "" {
		t.Fatalf("expected DisableCompression=true (empty Accept-Encoding), got %q", seenAcceptEncoding)
	}
	if resOK.RawBodyIncluded || resOK.Body != resOK.RedactedBody || strings.Contains(resOK.Body, "SuperSecretLive999") {
		t.Fatalf("Go default safe-body redaction failed: rawIncluded=%v body=%s", resOK.RawBodyIncluded, resOK.Body)
	}
	if strings.Contains(resOK.RedactedBody, "SuperSecretLive999") || resOK.RawSHA256 == resOK.RedactedSHA256 {
		t.Fatalf("Go dual-hash redaction failed: raw=%s red=%s body=%s", resOK.RawSHA256, resOK.RedactedSHA256, resOK.RedactedBody)
	}

	// 2b. Opt-in IncludeRawBody=true exposes wire body while matching RawSHA256 identically
	resRaw, ok := ExecuteScopedReadOnlyRequestWithOptions(
		privScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, nil,
		TransportOptions{IncludeRawBody: true},
	)
	if !ok || resRaw == nil || !resRaw.RawBodyIncluded || !strings.Contains(resRaw.Body, "SuperSecretLive999") || resRaw.RawSHA256 != resOK.RawSHA256 {
		t.Fatalf("Go opt-in IncludeRawBody failed: ok=%v res=%+v", ok, resRaw)
	}

	// 2c. Validated multi-IP fallback (["::1", "127.0.0.1"] against IPv4-only server falls back cleanly to 127.0.0.1)
	multiResolver := func(_ context.Context, _ string) ([]string, error) {
		return []string{"::1", "127.0.0.1"}, nil
	}
	resMulti, ok := ExecuteScopedReadOnlyRequestWithOptions(
		privScope, "GET", "http://rebind.rikka.test:"+portStr+"/health", 5*time.Second, 65536, nowISO, nil,
		TransportOptions{Resolver: multiResolver},
	)
	if !ok || resMulti == nil || resMulti.StatusCode != 200 || resMulti.PinnedIP != "127.0.0.1" {
		t.Fatalf("Go validated multi-IP fallback failed: ok=%v res=%+v", ok, resMulti)
	}

	// 3. 302 redirect to IMDS must NEVER be followed
	resRedir, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/redirect-imds", 5*time.Second, 65536, nowISO, nil)
	if !ok || resRedir == nil {
		t.Fatal("Go transport expected raw 302 response")
	}
	if resRedir.StatusCode != 302 || resRedir.FollowedRedirect || resRedir.Headers["location"] != "http://169.254.169.254/latest/meta-data" {
		t.Fatalf("Go redirect enforcement failed: %+v", resRedir)
	}

	// 4. CRLF/NUL header injection MUST fail closed (RK-N04)
	if _, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, map[string]string{"X-Test": "ok\r\nX-Injected: evil"}); ok {
		t.Fatal("Go transport must reject CRLF header value")
	}
	if _, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/health", 5*time.Second, 65536, nowISO, map[string]string{"Bad Header": "v"}); ok {
		t.Fatal("Go transport must reject invalid header name")
	}

	// 5. Slow-drip server MUST fail closed within total wall-clock deadline (RK-N05)
	t0 := time.Now()
	if _, ok := ExecuteScopedReadOnlyRequest(privScope, "GET", srv.URL+"/slow-drip", 300*time.Millisecond, 65536, nowISO, nil); ok {
		t.Fatal("Go transport must abort slow-drip response exceeding wall-clock deadline")
	}
	if elapsed := time.Since(t0); elapsed > 1200*time.Millisecond {
		t.Fatalf("slow-drip deadline took too long: %v", elapsed)
	}

	// 6. DNS pinning & rebinding simulation (RK-N02): resolver called ONCE, mixed global+private fails closed
	calls := 0
	rebindResolver := func(_ context.Context, host string) ([]string, error) {
		calls++
		if calls == 1 {
			return []string{"127.0.0.1"}, nil
		}
		return []string{"169.254.169.254"}, nil
	}
	resPin, ok := ExecuteScopedReadOnlyRequestWithOptions(
		privScope, "GET", "http://rebind.rikka.test:"+portStr+"/health", 5*time.Second, 65536, nowISO, nil,
		TransportOptions{Resolver: rebindResolver},
	)
	if !ok || resPin == nil || calls != 1 || !strings.Contains(resPin.Body, "host=rebind.rikka.test") {
		t.Fatalf("Go DNS pinning failed: ok=%v calls=%d res=%+v", ok, calls, resPin)
	}
	mixedResolver := func(_ context.Context, _ string) ([]string, error) {
		return []string{"8.8.8.8", "169.254.169.254"}, nil
	}
	if _, ok := ExecuteScopedReadOnlyRequestWithOptions(
		baseScope, "GET", "http://rebind.rikka.test:"+portStr+"/health", 5*time.Second, 65536, nowISO, nil,
		TransportOptions{Resolver: mixedResolver},
	); ok {
		t.Fatal("Go must fail closed when DNS returns mixed global + non-global IPs")
	}
}

func TestAtomicSecureTransportTLSSNIAndHostnameMismatch(t *testing.T) {
	// Generate ephemeral local CA + leaf cert valid ONLY for DNS SAN "tls-valid.rikka.test"
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Rikka Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "tls-valid.rikka.test"},
		DNSNames:     []string{"tls-valid.rikka.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}

	var seenSNI string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI = r.TLS.ServerName
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	localResolver := func(_ context.Context, _ string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}
	scope := map[string]any{
		"scope_id":              "SCOPE-GO-TLS",
		"roe_reference":         "ROE-TLS-2026",
		"authorized_by":         "Security Lead",
		"valid_from":            "2026-12-16T00:00:00Z",
		"valid_until":           "2026-12-17T00:00:00Z",
		"environment":           "Staging",
		"probing_mode":          "active_readonly",
		"authorized_hosts":      []string{"tls-valid.rikka.test", "tls-wrong.rikka.test"},
		"allowed_ports":         []int{port},
		"follow_redirects":      false,
		"allow_private_targets": true,
	}

	// Positive: pinned 127.0.0.1 with matching SNI & SAN passes
	res, ok := ExecuteScopedReadOnlyRequestWithOptions(
		scope, "GET", "https://tls-valid.rikka.test:"+portStr+"/health", 5*time.Second, 65536, "2026-12-16T08:00:00Z", nil,
		TransportOptions{Resolver: localResolver, RootCAs: pool},
	)
	if !ok || res == nil || res.StatusCode != 200 || seenSNI != "tls-valid.rikka.test" {
		t.Fatalf("expected valid TLS SNI pass, got ok=%v sni=%q res=%+v", ok, seenSNI, res)
	}

	// Negative: wrong logical hostname MUST fail TLS certificate verification!
	if _, ok := ExecuteScopedReadOnlyRequestWithOptions(
		scope, "GET", "https://tls-wrong.rikka.test:"+portStr+"/health", 5*time.Second, 65536, "2026-12-16T08:00:00Z", nil,
		TransportOptions{Resolver: localResolver, RootCAs: pool},
	); ok {
		t.Fatal("Go TLS transport MUST reject certificate hostname mismatch for tls-wrong.rikka.test")
	}
}

func TestMaturityVectorsParity(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "standards", "maturity-test-vectors.json"))
	if err != nil {
		t.Fatalf("read maturity-test-vectors.json: %v", err)
	}
	var doc struct {
		Version string `json:"version"`
		Vectors []struct {
			ID       string          `json:"id"`
			Input    MaturitySignals `json:"input"`
			Expected struct {
				AssetClass                      string `json:"asset_class"`
				ComparableWithTransactional     bool   `json:"comparable_with_transactional"`
				EngineeringMaturityScore        int    `json:"engineering_maturity_score"`
				EngineeringMaturityLevel        string `json:"engineering_maturity_level"`
				AutomatedThreatResilienceScore  int    `json:"automated_threat_resilience_score"`
				AutomatedThreatResilienceRating string `json:"automated_threat_resilience_rating"`
				ProductionFitness               string `json:"production_fitness"`
				RemediationStrategy             string `json:"remediation_strategy"`
				HasDisclaimer                   bool   `json:"has_disclaimer"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse maturity-test-vectors.json: %v", err)
	}
	if len(doc.Vectors) < 6 {
		t.Fatalf("expected >= 6 maturity vectors, got %d", len(doc.Vectors))
	}
	for _, vec := range doc.Vectors {
		got := EvaluateMaturityProfile(vec.Input)
		if got.PolicyVersion != PolicyVersion || got.ControlID != "RIKKA-ARCH-01" {
			t.Fatalf("%s: bad header policy=%s control=%s", vec.ID, got.PolicyVersion, got.ControlID)
		}
		if got.AssetClass != vec.Expected.AssetClass || got.ComparableWithTransactional != vec.Expected.ComparableWithTransactional {
			t.Fatalf("%s: asset_class=%s comparable=%v, want %s/%v", vec.ID, got.AssetClass, got.ComparableWithTransactional, vec.Expected.AssetClass, vec.Expected.ComparableWithTransactional)
		}
		if got.EngineeringMaturityScore != vec.Expected.EngineeringMaturityScore || got.EngineeringMaturityLevel != vec.Expected.EngineeringMaturityLevel {
			t.Fatalf("%s: maturity=%d/%s, want %d/%s", vec.ID, got.EngineeringMaturityScore, got.EngineeringMaturityLevel, vec.Expected.EngineeringMaturityScore, vec.Expected.EngineeringMaturityLevel)
		}
		if got.AutomatedThreatResilienceScore != vec.Expected.AutomatedThreatResilienceScore || got.AutomatedThreatResilienceRating != vec.Expected.AutomatedThreatResilienceRating {
			t.Fatalf("%s: auto=%d/%s, want %d/%s", vec.ID, got.AutomatedThreatResilienceScore, got.AutomatedThreatResilienceRating, vec.Expected.AutomatedThreatResilienceScore, vec.Expected.AutomatedThreatResilienceRating)
		}
		if got.ProductionFitness != vec.Expected.ProductionFitness || got.RemediationStrategy != vec.Expected.RemediationStrategy {
			t.Fatalf("%s: fitness=%s strategy=%s, want %s/%s", vec.ID, got.ProductionFitness, got.RemediationStrategy, vec.Expected.ProductionFitness, vec.Expected.RemediationStrategy)
		}
		hasDisc := got.ComparabilityDisclaimer != nil && len(*got.ComparabilityDisclaimer) > 10
		if hasDisc != vec.Expected.HasDisclaimer {
			t.Fatalf("%s: has_disclaimer=%v, want %v", vec.ID, hasDisc, vec.Expected.HasDisclaimer)
		}
	}
}
