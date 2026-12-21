package execution

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateRelativeURI(t *testing.T) {
	valid := []struct {
		in    string
		path  string
		query string
	}{
		{"/socinsweb/tms/list?customerId=123", "/socinsweb/tms/list", "customerId=123"},
		{"/ptsshweb/api/run", "/ptsshweb/api/run", ""},
		{"/iitanalysis/v1/query?a=1&b=2", "/iitanalysis/v1/query", "a=1&b=2"},
		{"/", "/", ""},
	}
	for _, tc := range valid {
		p, q, err := ValidateRelativeURI(tc.in)
		if err != nil {
			t.Fatalf("ValidateRelativeURI(%q) unexpected error: %v", tc.in, err)
		}
		if p != tc.path || q != tc.query {
			t.Fatalf("ValidateRelativeURI(%q) = (%q,%q), want (%q,%q)", tc.in, p, q, tc.path, tc.query)
		}
	}

	invalid := []string{
		"",
		"   ",
		"socinsweb/list",
		"http://evil.com/a",
		"https://evil.com/a",
		"//evil.com/a",
		"/socinsweb\\..\\admin",
		"/socinsweb/../xinsbmanage/a",
		"/socinsweb/./list",
		"/socinsweb/..;/admin",
		"/socinsweb/%2e%2e/admin",
		"/socinsweb/%252e%252e/admin",
		"/socinsweb/%2fadmin",
		"/socinsweb/%5cadmin",
		"/socinsweb/a#frag",
		"/socinsweb/a\r\nX-Injected: 1",
		"/socinsweb/a\nfoo",
		"/socinsweb/a\x00b",
		"/socinsweb@evil.com/a",
		"/socinsweb/foo bar",
		"/a://b",
	}
	for _, raw := range invalid {
		if _, _, err := ValidateRelativeURI(raw); err == nil {
			t.Errorf("ValidateRelativeURI(%q) expected error, got nil", raw)
		}
	}
}

func TestMatchAllowedPathPrefixes(t *testing.T) {
	prefixes := []string{"/socinsweb/", "/ptsshweb", "/iitanalysis/"}
	allow := []string{
		"/socinsweb",
		"/socinsweb/",
		"/socinsweb/tms/employeeinsurance/pageEmployeeWithInsuranceState",
		"/ptsshweb",
		"/ptsshweb/v1/tasks",
		"/iitanalysis/report",
	}
	for _, p := range allow {
		if !MatchAllowedPathPrefixes(p, prefixes) {
			t.Errorf("expected prefix allow for %q", p)
		}
	}
	deny := []string{
		"/",
		"/socinsweb_admin/users",
		"/socinsweb2/api",
		"/xinsbmanage/home",
		"/ptsmanage/config",
		"/iitmanage/secret",
	}
	for _, p := range deny {
		if MatchAllowedPathPrefixes(p, prefixes) {
			t.Errorf("expected prefix deny for %q", p)
		}
	}
	if !MatchAllowedPathPrefixes("/anything", nil) {
		t.Error("empty prefixes should allow all paths within service origin")
	}
}

func TestGenericHTTPProdGuardAndApprovalConstraint(t *testing.T) {
	prodEntries := []EnvEntry{
		{Key: "prod", Label: "环境"},
		{Key: "ptax-prod", Label: "税务"},
		{Key: "prod_1", Label: "集群"},
		{Key: "PRD", Label: ""},
		{Key: "production", Label: ""},
		{Key: "online", Label: ""},
		{Key: "live", Label: ""},
		{Key: "release", Label: ""},
		{Key: "custom", Label: "生产环境"},
		{Key: "custom2", Label: "线上环境"},
	}
	for _, e := range prodEntries {
		if !IsProdEnv(e) {
			t.Errorf("expected IsProdEnv(%+v) = true", e)
		}
	}
	nonProd := []EnvEntry{
		{Key: "dev", Label: "开发"},
		{Key: "test", Label: "测试"},
		{Key: "ptax-test", Label: "非生产测试"},
		{Key: "sit", Label: "非线上集成"},
		{Key: "producer-test", Label: "MQ 测试"},
		{Key: "delivery", Label: "交付测试"},
	}
	for _, e := range nonProd {
		if IsProdEnv(e) {
			t.Errorf("expected IsProdEnv(%+v) = false", e)
		}
	}

	toolNoApprove := &Tool{
		Name:     "prod_bad",
		Method:   "HTTP",
		Approval: "off",
		Config: ToolConfig{
			GenericHTTP: &GenericHTTPConfig{
				AllowedServices: []string{"svc"},
				AllowProd:       true,
			},
		},
	}
	if err := toolNoApprove.Normalize(); err == nil {
		t.Fatal("expected allow_prod + approval=off to fail Normalize")
	}
	if err := ValidateGenericHTTPApproval(toolNoApprove); err == nil {
		t.Fatal("expected allow_prod + approval=off to fail ValidateGenericHTTPApproval")
	}

	svc := &EnvService{
		Name: "openxsb-web",
		Envs: []EnvEntry{
			{Key: "test", Label: "测试", BaseURL: "http://openxsb-test.local"},
			{Key: "prod", Label: "生产", BaseURL: "https://openxsb-prod.local"},
		},
	}
	eng := New(Options{
		EnvService: func(name string) *EnvService {
			if name == "openxsb-web" {
				return svc
			}
			return nil
		},
	})
	testOnly := &Tool{
		Name:     "openxsb_test",
		Method:   "HTTP",
		Approval: "off",
		Config: ToolConfig{
			GenericHTTP: &GenericHTTPConfig{
				AllowedServices:     []string{"openxsb-web"},
				AllowedPathPrefixes: []string{"/socinsweb/", "/ptsshweb/", "/iitanalysis/"},
			},
		},
	}
	schema := eng.McpInputSchema(testOnly)
	rawSchema, _ := json.Marshal(schema)
	if strings.Contains(string(rawSchema), "openxsb-test.local") || strings.Contains(string(rawSchema), "openxsb-prod.local") {
		t.Fatalf("schema leaked base_url: %s", rawSchema)
	}
	envProp := schema["properties"].(map[string]any)["env"].(map[string]any)
	envEnum := envProp["enum"].([]any)
	if len(envEnum) != 1 || envEnum[0] != "test" {
		t.Fatalf("expected only test env in schema enum, got %+v", envEnum)
	}
	if _, err := eng.Prepare(testOnly, map[string]any{"env": "prod", "uri": "/socinsweb/a"}); err == nil {
		t.Fatal("expected prod call to be rejected when allow_prod=false")
	}
	if _, err := eng.Prepare(testOnly, map[string]any{"service": "xinsbmanage", "env": "test", "uri": "/xinsbmanage/a"}); err == nil {
		t.Fatal("expected unlisted service to be rejected")
	}
}

func TestGenericHTTPCallerHeadersAndSafeRespHeaders(t *testing.T) {
	badHeaders := []struct{ k, v string }{
		{"Cookie", "a=1"},
		{"Authorization", "Bearer xxx"},
		{"xsrf-token", "fake"},
		{"X-CSRF-Token", "fake"},
		{"X-Auth-Token", "fake"},
		{"Origin", "http://evil.com"},
		{"Referer", "http://evil.com/x"},
		{"Host", "evil.com"},
		{"Content-Length", "10"},
		{"X-Forwarded-For", "1.2.3.4"},
		{"X-Forwarded-Host", "evil.com"},
		{"X-Real-IP", "1.2.3.4"},
		{"X-Test", "a\r\nX-Injected: 1"},
		{"X-Bad Name", "v"},
		{"X-Bad:Name", "v"},
	}
	for _, h := range badHeaders {
		if err := ValidateCallerHeader(h.k, h.v); err == nil {
			t.Errorf("ValidateCallerHeader(%q, %q) expected error", h.k, h.v)
		}
	}
	goodHeaders := []struct{ k, v string }{
		{"Accept", "application/json"},
		{"Content-Type", "application/json;charset=UTF-8"},
		{"X-Requested-With", "XMLHttpRequest"},
		{"X-Custom-Flag", "on"},
	}
	for _, h := range goodHeaders {
		if err := ValidateCallerHeader(h.k, h.v); err != nil {
			t.Errorf("ValidateCallerHeader(%q, %q) unexpected error: %v", h.k, h.v, err)
		}
	}

	rawResp := map[string]string{
		"Content-Type":       "application/json;charset=UTF-8",
		"Set-Cookie":         "sid=super-secret-cookie",
		"Set-Cookie2":        "sid=2",
		"Authorization":      "Bearer secret-tok",
		"X-Auth-Token":       "tok-123456",
		"XSRF-TOKEN":         "csrf-123456",
		"WWW-Authenticate":   "Basic",
		"Proxy-Authenticate": "Basic",
		"traceId":            "srv-trace-001",
		"rpcId":              "0.1",
		"X-Request-Id":       "req-999-secretval",
	}
	safe := FilterSafeResponseHeaders(rawResp, func(s string) string {
		return strings.ReplaceAll(s, "secretval", "******")
	})
	for _, forbidden := range []string{"Set-Cookie", "Set-Cookie2", "Authorization", "X-Auth-Token", "XSRF-TOKEN", "WWW-Authenticate", "Proxy-Authenticate"} {
		if _, ok := safe[forbidden]; ok {
			t.Errorf("sensitive response header %q was not filtered", forbidden)
		}
	}
	if safe["traceId"] != "srv-trace-001" || safe["rpcId"] != "0.1" || safe["X-Request-Id"] != "req-999-******" {
		t.Fatalf("unexpected safe response headers: %+v", safe)
	}
}

func TestCookieCSRFValueExactPriorityAndRedirectScrub(t *testing.T) {
	matched := []Cookie{
		{Name: "other_csrf", Value: "wrong-csrf"},
		{Name: "xsrf-token", Value: "exact-xsrf%2Bval"},
	}
	if got := CookieCSRFValue("xsrf-token", matched); got != "exact-xsrf+val" {
		t.Fatalf("CookieCSRFValue exact match = %q, want exact-xsrf+val", got)
	}
	if got := CookieCSRFValue("x-xsrf-token", matched); got != "exact-xsrf+val" {
		t.Fatalf("CookieCSRFValue stripped x- match = %q, want exact-xsrf+val", got)
	}
	if got := CookieCSRFValue("x-csrf-token", []Cookie{{Name: "my_csrf_tok", Value: "fallback"}}); got != "fallback" {
		t.Fatalf("CookieCSRFValue fallback = %q, want fallback", got)
	}

	var targetGotXSRF, targetGotSiteHdr bool
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetGotXSRF = hasHeaderCI(r.Header, "xsrf-token")
		targetGotSiteHdr = hasHeaderCI(r.Header, "x-api-key")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer otherSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherSrv.URL+"/dest", http.StatusFound)
	}))
	defer originSrv.Close()

	var exactKeySeen bool
	baseRT := http.DefaultTransport
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == strings.TrimPrefix(originSrv.URL, "http://") {
			if _, ok := r.Header["xsrf-token"]; ok {
				exactKeySeen = true
			}
		}
		return baseRT.RoundTrip(r)
	})

	eng := New(Options{
		HTTPClient: &http.Client{Transport: rt},
		Header: func(u, name string) (string, error) {
			if strings.EqualFold(name, "x-api-key") {
				return "secret-site-header", nil
			}
			return "", nil
		},
	})
	res, err := eng.callHTTP(&Tool{CredHeaders: []string{"xsrf-token", "x-api-key"}}, "GET", originSrv.URL+"/start", map[string]string{}, "", []Cookie{
		{Name: "xsrf-token", Value: "xsrf-secret-123456", Domain: "127.0.0.1", Path: "/"},
	}, "test", nil)
	if err != nil || res.Error != "" {
		t.Fatalf("callHTTP err=%v resErr=%s", err, res.Error)
	}
	if !exactKeySeen {
		t.Fatal("expected exact lowercase header key xsrf-token to be preserved on wire")
	}
	if targetGotXSRF || targetGotSiteHdr {
		t.Fatalf("cross-origin redirect leaked headers: xsrf=%v siteHdr=%v", targetGotXSRF, targetGotSiteHdr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type noopSessions struct{}

func (noopSessions) Begin(string) (Session, error)    { return nil, nil }
func (noopSessions) ReloginWS(string) (bool, error)   { return false, nil }

func TestGenericHTTPNoAutoTraceAndEnvelopeExtraction(t *testing.T) {
	var sawTraceHdr, sawRPCHdr bool
	var gotOrigin, gotCT, gotQuery, gotBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTraceHdr = hasHeaderCI(r.Header, "traceId") || hasHeaderCI(r.Header, "trace-id") || hasHeaderCI(r.Header, "x-trace-id")
		sawRPCHdr = hasHeaderCI(r.Header, "rpcId") || hasHeaderCI(r.Header, "rpc-id") || hasHeaderCI(r.Header, "x-rpc-id")
		gotOrigin = r.Header.Get("Origin")
		gotCT = r.Header.Get("Content-Type")
		gotQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)

		switch r.URL.Path {
		case "/socinsweb/hdr-trace":
			w.Header()["traceId"] = []string{"srv-hdr-trace-123"}
			w.Header()["rpcId"] = []string{"0.2"}
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			w.Header().Set("Set-Cookie", "sid=secret-cookie-value-999")
			w.Header().Set("X-Auth-Token", "secret-hdr-tok-999")
			io.WriteString(w, `{"code":0,"echo":"secret-cookie-value-999"}`)
		case "/socinsweb/body-trace":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `{"traceId":"srv-body-trace-456","rpcId":"1.3","msg":"boom"}`)
		case "/socinsweb/no-trace":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
		case "/socinsweb/large":
			w.Header().Set("Content-Type", "application/json")
			big := strings.Repeat("a", MaxResult+10000)
			io.WriteString(w, `{"id":"keep","big":"`+big+`"}`)
		}
	}))
	defer srv.Close()

	svc := &EnvService{
		Name:       "openxsb-web",
		DefaultEnv: "test",
		Envs:       []EnvEntry{{Key: "test", BaseURL: srv.URL}},
	}
	eng := New(Options{
		HTTPClient: srv.Client(),
		Sessions:   noopSessions{},
		Cookies: func(string) ([]Cookie, string) {
			return []Cookie{
				{Name: "sid", Value: "secret-cookie-value-999", Domain: "127.0.0.1", Path: "/"},
				{Name: "xsrf-token", Value: "xsrf-secret-value-888", Domain: "127.0.0.1", Path: "/"},
			}, "test-jar"
		},
		EnvService: func(name string) *EnvService {
			if name == "openxsb-web" {
				return svc
			}
			return nil
		},
	})
	tool := &Tool{
		Name:     "ghttp",
		Method:   "HTTP",
		Approval: "off",
		Headers:  map[string]string{"X-Requested-With": "XMLHttpRequest"},
		Config: ToolConfig{
			GenericHTTP: &GenericHTTPConfig{
				AllowedServices:     []string{"openxsb-web"},
				AllowedMethods:      []string{"GET", "POST"},
				AllowedPathPrefixes: []string{"/socinsweb/"},
			},
		},
	}

	// 1) GET with body rejected
	if _, err := eng.Prepare(tool, map[string]any{"method": "GET", "uri": "/socinsweb/no-trace", "body": `{"a":1}`}); err == nil {
		t.Fatal("expected GET with non-empty body to fail")
	}

	// 2) POST with query + native object body: no traceId/rpcId injected, header traceId/rpcId extracted & scrubbed
	p1, err := eng.Prepare(tool, map[string]any{
		"method": "POST",
		"uri":    "/socinsweb/hdr-trace?customerId=1",
		"query":  map[string]any{"pageNo": 2},
		"body":   map[string]any{"status": "active"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r1, err := eng.Send(p1)
	if err != nil {
		t.Fatal(err)
	}
	if sawTraceHdr || sawRPCHdr {
		t.Fatalf("outbound request must NOT auto-inject traceId/rpcId headers (trace=%v rpc=%v)", sawTraceHdr, sawRPCHdr)
	}
	if gotOrigin != srv.URL {
		t.Fatalf("auto Origin = %q, want %q", gotOrigin, srv.URL)
	}
	if !strings.Contains(gotCT, "application/json") {
		t.Fatalf("expected auto JSON Content-Type, got %q", gotCT)
	}
	if !strings.Contains(gotQuery, "customerId=1") || !strings.Contains(gotQuery, "pageNo=2") {
		t.Fatalf("query merge failed: %q", gotQuery)
	}
	if gotBody != `{"status":"active"}` {
		t.Fatalf("body = %q", gotBody)
	}
	if !r1.JSONEnvelope || r1.TraceID != "srv-hdr-trace-123" || r1.RPCID != "0.2" {
		t.Fatalf("unexpected r1 metadata: env=%v trace=%q rpc=%q", r1.JSONEnvelope, r1.TraceID, r1.RPCID)
	}
	if strings.Contains(r1.Body, "secret-cookie-value-999") || strings.Contains(r1.Body, "Set-Cookie") || strings.Contains(r1.Body, "X-Auth-Token") {
		t.Fatalf("response envelope leaked sensitive values/headers: %s", r1.Body)
	}

	// 3) 500 with body traceId/rpcId fallback
	p2, err := eng.Prepare(tool, map[string]any{"method": "POST", "uri": "/socinsweb/body-trace", "body": `{}`})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := eng.Send(p2)
	if err != nil {
		t.Fatal(err)
	}
	var e2 map[string]any
	if err := json.Unmarshal([]byte(r2.Body), &e2); err != nil {
		t.Fatalf("invalid envelope json: %v body=%s", err, r2.Body)
	}
	if e2["ok"] != false || e2["status"] != float64(500) || e2["traceId"] != "srv-body-trace-456" || e2["rpcId"] != "1.3" {
		t.Fatalf("unexpected 500 envelope: %+v", e2)
	}

	// 4) Neither header nor body has traceId/rpcId -> omitted from envelope
	p3, err := eng.Prepare(tool, map[string]any{"method": "GET", "uri": "/socinsweb/no-trace"})
	if err != nil {
		t.Fatal(err)
	}
	r3, err := eng.Send(p3)
	if err != nil {
		t.Fatal(err)
	}
	var e3 map[string]any
	if err := json.Unmarshal([]byte(r3.Body), &e3); err != nil {
		t.Fatal(err)
	}
	if _, hasT := e3["traceId"]; hasT {
		t.Fatalf("expected traceId omitted when absent from server response: %s", r3.Body)
	}
	if _, hasR := e3["rpcId"]; hasR {
		t.Fatalf("expected rpcId omitted when absent from server response: %s", r3.Body)
	}

	// 5) Large JSON response truncated with snapshot preserved
	p4, err := eng.Prepare(tool, map[string]any{"method": "GET", "uri": "/socinsweb/large"})
	if err != nil {
		t.Fatal(err)
	}
	r4, snap, err := eng.SendWithJSONSnapshot(p4)
	if err != nil {
		t.Fatal(err)
	}
	if !r4.Truncated || len(r4.Body) > MaxResult || !strings.Contains(snap, "keep") {
		t.Fatalf("expected truncated envelope <= %d with snapshot, got truncated=%v len=%d snapLen=%d", MaxResult, r4.Truncated, len(r4.Body), len(snap))
	}
}
