package app

import (
	"action2mcp/internal/execution"
	"action2mcp/internal/mwconfig"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestLoginCenterListsAndChecksExecutionTargets(t *testing.T) {
	a := approvalTestApp(t)
	handler := a.Handler()
	const recorded = "https://recorded.example.test"
	const testSite = "https://portal.example.test"
	const prodSite = "http://portal.example.test"
	const sqlSite = "https://sql.example.test"
	a.store.EnsureSite(recorded)
	svc := &execution.EnvService{Name: "portal", Envs: []execution.EnvEntry{
		{Key: "test", BaseURL: testSite + "/test"},
		{Key: "preview", BaseURL: testSite + "/preview"},
		{Key: "prod", BaseURL: prodSite},
	}}
	if err := a.store.SaveEnvService(svc); err != nil {
		t.Fatal(err)
	}
	tool := &Tool{Name: "task_result", Method: "GET", URL: recorded + "/api/tasks", CredHeaders: []string{"x-api-key"}, Config: execution.ToolConfig{EnvService: svc.Name}}
	if err := a.tools().Persist(tool); err != nil {
		t.Fatal(err)
	}
	mw := sqlConsoleTestMW("datark_sql", "wss://sql.example.test/api/private-ws-path")
	bindCookieHeader(mw)
	requireApprovalAPIResponse(t, envAPIRequest(t, handler, http.MethodPost, "/api/middleware", mw), http.StatusOK, nil)
	if err := a.store.SaveMiddleware(&mwconfig.Middleware{Name: "native", Type: "redis", Config: mwconfig.MWConfig{Host: "sql.example.test"}}); err != nil {
		t.Fatal(err)
	}
	token := privateTestValue(t)
	if err := a.loginRuntime().HarvestRequestHeader("", testSite, "x-api-key", token); err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID       int64
		Origin   string
		Tools    []string
		ToolEnvs map[string]struct {
			Service string
			Envs    []string
		} `json:"tool_envs"`
		Middleware []struct {
			Name    string
			Tools   []string
			Headers []string `json:"header_refs"`
		}
	}
	response := envAPIRequest(t, handler, http.MethodGet, "/api/sites", nil)
	requireApprovalAPIResponse(t, response, http.StatusOK, &rows)
	if strings.Contains(response.Body.String(), token) || strings.Contains(response.Body.String(), "private-ws-path") {
		t.Fatal("site associations exposed credentials or the full middleware URL")
	}
	if len(rows) != 4 {
		t.Fatalf("got %d sites, want 4 distinct origins", len(rows))
	}
	for _, s := range rows {
		var missing string
		switch s.Origin {
		case testSite, prodSite:
			want := []string{"test", "preview"}
			if s.Origin == prodSite {
				want = []string{"prod"}
				missing = "x-api-key" // present only on the HTTPS site
			}
			bound := s.ToolEnvs[tool.Name]
			if !slices.Equal(s.Tools, []string{tool.Name}) || bound.Service != svc.Name || !slices.Equal(bound.Envs, want) || len(s.Middleware) != 0 {
				t.Fatalf("wrong environment associations: %+v", s)
			}
		case sqlSite:
			if len(s.Tools) != 0 || len(s.Middleware) != 1 {
				t.Fatalf("wrong SQL console association: %+v", s)
			}
			m := s.Middleware[0]
			if m.Name != mw.Name || !slices.Equal(m.Tools, []string{mwconfig.WSSQLQueryTool}) || !slices.Equal(m.Headers, []string{"sso-epctoken"}) {
				t.Fatalf("wrong SQL console association: %+v", s)
			}
			missing = "sso-epctoken"
		case recorded:
			if len(s.Tools)+len(s.ToolEnvs)+len(s.Middleware) != 0 {
				t.Fatalf("unselectable recording origin still linked: %+v", s)
			}
		default:
			t.Fatalf("unexpected site %s", s.Origin)
		}
		if missing != "" {
			var check struct {
				OK  bool
				Msg string
			}
			w := envAPIRequest(t, handler, http.MethodPost, "/api/sites/"+itoa64(s.ID)+"/check", nil)
			requireApprovalAPIResponse(t, w, http.StatusOK, &check)
			if check.OK || !strings.Contains(check.Msg, missing) {
				t.Fatalf("check for %s should report missing %s: %+v", s.Origin, missing, check)
			}
		}
	}
}
