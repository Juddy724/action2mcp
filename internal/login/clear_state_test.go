package login

import (
	sitecfg "action2mcp/internal/site"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClearSiteStateUnifiedAndRestoreOnFail(t *testing.T) {
	a := testLoginService(t)
	origin := "https://datark.corp.test"
	initialCookies := []Cookie{
		{Name: "host_sid", Value: "old-host", Domain: "datark.corp.test", Path: "/"},
		{Name: "parent_sso", Value: "shared-sso", Domain: ".corp.test", Path: "/"},
		{Name: "other_sid", Value: "other", Domain: "other.example", Path: "/"},
	}
	a.repo.ReplaceCookies(initialCookies)
	if err := a.HarvestRequestHeader("", origin+"/api", "sso-epctoken", "old-token-111111111111111111111111"); err != nil {
		t.Fatal(err)
	}

	// Snapshot + clear with includeParentCookies=false (runtime SSO auto-relogin path).
	snap := a.clearSiteStateWithSnapshot(origin, false)
	if _, err := a.GetSiteHeader(origin, "sso-epctoken"); err == nil {
		t.Fatal("expected site_headers to be cleared by clearSiteStateWithSnapshot")
	}
	gotCookies := a.repo.AllCookies()
	if len(gotCookies) != 2 {
		t.Fatalf("expected parent_sso and other_sid preserved when includeParentCookies=false, got %+v", gotCookies)
	}
	for _, c := range gotCookies {
		if c.Name == "host_sid" {
			t.Fatalf("host cookie was not cleared: %+v", gotCookies)
		}
	}

	// Restore on failed non-interactive check must restore BOTH cookies and site_headers.
	a.restoreSiteState(origin, snap)
	if len(a.repo.AllCookies()) != 3 {
		t.Fatalf("expected all 3 cookies restored, got %+v", a.repo.AllCookies())
	}
	restoredTok, err := a.GetSiteHeader(origin, "sso-epctoken")
	if err != nil || restoredTok != "old-token-111111111111111111111111" {
		t.Fatalf("expected restored site header, got %q err=%v", restoredTok, err)
	}

	// Full clear with includeParentCookies=true (SmartOpenLogin / cold form path) drops parent cookie too.
	a.ClearSiteState(origin, true)
	if _, err := a.GetSiteHeader(origin, "sso-epctoken"); err == nil {
		t.Fatal("expected site_headers cleared by ClearSiteState")
	}
	remaining := a.repo.AllCookies()
	if len(remaining) != 1 || remaining[0].Name != "other_sid" {
		t.Fatalf("expected only other_sid remaining after full clear, got %+v", remaining)
	}
}

func TestCheckSiteSendsRequiredHarvestedHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("sso-epctoken") != "valid-token-2222222222222222222222" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"code":"unauth","msg":"请登录"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"head":{"code":"00000000","status":"Y"},"body":[]}`))
	}))
	defer srv.Close()

	a := testLoginService(t)
	site := &sitecfg.Site{
		Origin:   srv.URL,
		Name:     "header-auth-site",
		Method:   sitecfg.MethodSSO,
		CheckURL: srv.URL + "/api/check",
	}
	if err := a.repo.(*loginTestRepository).SaveSite(site); err != nil {
		t.Fatal(err)
	}
	bindingURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/ws/execute"
	a.options.MiddlewareBindings = func() []MiddlewareBinding {
		return []MiddlewareBinding{{URL: bindingURL, Names: []string{"sso-epctoken"}}}
	}

	if ok, _ := a.CheckSite(site); ok {
		t.Fatal("expected CheckSite to fail before sso-epctoken is harvested")
	}

	if err := a.HarvestRequestHeader("", srv.URL+"/api/check", "sso-epctoken", "valid-token-2222222222222222222222"); err != nil {
		t.Fatal(err)
	}
	if ok, why := a.CheckSite(site); !ok {
		t.Fatalf("expected CheckSite to pass once sso-epctoken is harvested, got why=%q", why)
	}
}

func TestCheckSiteRequiresAllToolHeadersEvenWhenCookiePassesProbe(t *testing.T) {
	srv := loginTestServer(t)
	defer srv.Close()
	a := testLoginService(t)
	site := a.repo.EnsureSite(srv.URL)
	site.CheckURL = srv.URL + "/me"
	a.repo.ReplaceCookies([]Cookie{{Name: "sid", Value: "ok-session", Domain: "127.0.0.1", Path: "/"}})
	a.options.MiddlewareBindings = func() []MiddlewareBinding {
		return []MiddlewareBinding{{URL: srv.URL + "/execute", Names: []string{"x-api-key", "sso-epctoken"}}}
	}
	if err := a.HarvestRequestHeader("", srv.URL, "x-api-key", "available-key"); err != nil {
		t.Fatal(err)
	}
	if ok, why := a.CheckSite(site); ok || !strings.Contains(why, "sso-epctoken") {
		t.Fatalf("cookie-only probe masked missing tool header: ok=%v why=%q", ok, why)
	}
	got, _ := a.repo.GetSite(site.ID)
	if got.Status == "valid" || !strings.Contains(got.LastError, "sso-epctoken") {
		t.Fatalf("stored status=%s error=%q", got.Status, got.LastError)
	}
	if err := a.HarvestRequestHeader("", srv.URL, "sso-epctoken", "available-token"); err != nil {
		t.Fatal(err)
	}
	if ok, why := a.CheckSite(site); !ok {
		t.Fatalf("complete session failed its check: %s", why)
	}
}

func TestCheckSiteRejectsOtherSitesCookiesAndHTTPFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte("portal"))
	}))
	defer srv.Close()
	a := testLoginService(t)
	site := a.repo.EnsureSite(srv.URL)
	a.repo.ReplaceCookies([]Cookie{{Name: "sid", Value: "other", Domain: "other.test", Path: "/"}})
	if ok, why := a.CheckSite(site); ok || !strings.Contains(why, "Cookie") {
		t.Fatalf("unrelated cookie validated a public homepage: ok=%v why=%q", ok, why)
	}
	site.CheckURL = srv.URL + "/unavailable"
	if ok, why := a.CheckSite(site); ok || !strings.Contains(why, "503") {
		t.Fatalf("unavailable check URL: ok=%v why=%q", ok, why)
	}
}
