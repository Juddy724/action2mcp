package login

import (
	"action2mcp/internal/execution"
	"reflect"
	"strings"
	"testing"
)

func TestRequiredSiteHeadersSkipsCookieJarRef(t *testing.T) {
	a := testLoginService(t)
	raw := "wss://sql.example.com/api/ws"
	a.options.MiddlewareBindings = func() []MiddlewareBinding {
		return []MiddlewareBinding{{URL: raw, Names: []string{"cookie", "sso-epctoken"}}}
	}
	site := a.repo.EnsureSite(raw)
	if site == nil {
		t.Fatal("expected site for wss URL")
	}
	need := a.requiredSiteHeaders(site)
	for _, n := range need {
		if strings.EqualFold(n, "cookie") {
			t.Fatalf("required headers should exclude cookie: %v", need)
		}
	}
	if len(need) != 1 || need[0] != "sso-epctoken" {
		t.Fatalf("required headers=%v", need)
	}
}

func TestHeaderRequirementsFollowEnvironmentAndExecutionSource(t *testing.T) {
	a := testLoginService(t)
	repo := a.repo.(*loginTestRepository)
	site := repo.EnsureSite("https://portal.example.test")
	source := "https://old.example.test"
	repo.envs = []*execution.EnvService{{Name: "portal", Envs: []execution.EnvEntry{
		{Key: "old", BaseURL: source}, {Key: "test", BaseURL: site.Origin},
	}}}
	repo.tools = []*Tool{
		{Method: "POST", URL: source + "/api/read", CredHeaders: []string{"x-xsrf-token", "sso-epctoken"}, Config: execution.ToolConfig{EnvService: "portal"}},
		{Method: "GET", URL: "http://portal.example.test/api", CredHeaders: []string{"wrong-scheme-token"}},
	}
	repo.ReplaceCookies([]Cookie{{Name: "XSRF-TOKEN", Value: "from-cookie", Domain: "portal.example.test", Path: "/api"}})
	required, probe := a.siteHeaderNames(site)
	if !reflect.DeepEqual(required, []string{"sso-epctoken"}) || !reflect.DeepEqual(probe, []string{"sso-epctoken", "x-xsrf-token"}) {
		t.Fatalf("required=%v probe=%v", required, probe)
	}
	a.options.MiddlewareBindings = func() []MiddlewareBinding {
		return []MiddlewareBinding{{URL: "wss://portal.example.test/ws", Names: []string{"x-xsrf-token"}}}
	}
	if want := []string{"sso-epctoken", "x-xsrf-token"}; !reflect.DeepEqual(a.requiredSiteHeaders(site), want) {
		t.Fatal("an explicit WS header reference must be captured even with a matching CSRF cookie")
	}
}
