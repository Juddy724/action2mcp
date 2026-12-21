package app

import (
	"action2mcp/internal/credential"
	"action2mcp/internal/execution"
	"action2mcp/internal/mcp"
	"action2mcp/internal/pagination"
	sitecfg "action2mcp/internal/site"
	"action2mcp/internal/store"
	"action2mcp/internal/vault"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestGenericHTTPSharedGatewayReloginAuditFlowAndTransfer(t *testing.T) {
	var mu sync.Mutex
	var loginHits atomic.Int32
	var validToken atomic.Value
	validToken.Store("initial-sso-tok-123456")
	var sawTraceOutbound atomic.Bool
	var lastXSRF string

	var gatewayURL string
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.Method == http.MethodGet {
			io.WriteString(w, `<form><input name="csrf_token" value="login-csrf-999"></form>`)
			return
		}
		if r.URL.Path == "/do-login" && r.Method == http.MethodPost {
			loginHits.Add(1)
			tok := "relogged-sso-tok-654321"
			validToken.Store(tok)
			http.SetCookie(w, &http.Cookie{Name: "ucSsoToken", Value: tok, Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "xsrf-token", Value: "xsrf-relogged-888888", Path: "/"})
			io.WriteString(w, `{"ok":true}`)
			return
		}
		for k := range r.Header {
			if strings.EqualFold(k, "traceId") || strings.EqualFold(k, "trace-id") || strings.EqualFold(k, "rpcId") || strings.EqualFold(k, "rpc-id") {
				sawTraceOutbound.Store(true)
			}
		}
		mu.Lock()
		lastXSRF = r.Header.Get("xsrf-token")
		mu.Unlock()
		c, err := r.Cookie("ucSsoToken")
		if err != nil || c.Value != validToken.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"code":401,"msg":"not logged in"}`)
			return
		}
		switch r.URL.Path {
		case "/socinsweb/tms/list":
			w.Header()["traceId"] = []string{"gw-socins-trace-001"}
			w.Header()["rpcId"] = []string{"0.1"}
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			w.Header().Set("Set-Cookie", "leakCheck=never-expose-cookie-123")
			io.WriteString(w, `{"svc":"socinsweb","q":"`+r.URL.RawQuery+`","origin":"`+r.Header.Get("Origin")+`"}`)
		case "/iitanalysis/api/stat":
			w.Header()["traceId"] = []string{"gw-iit-trace-002"}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"svc":"iitanalysis"}`)
		case "/ptsshweb/api/err":
			w.Header()["traceId"] = []string{"gw-pts-trace-500"}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `{"svc":"ptsshweb","err":"upstream boom"}`)
		case "/socinsweb/api/big":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"tag":"big-ok","data":"`+strings.Repeat("x", execution.MaxResult+4096)+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"err":"not found"}`)
		}
	}))
	defer gateway.Close()
	gatewayURL = gateway.URL

	opentax := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appKey := r.Header.Get("appKey")
		w.Header()["traceId"] = []string{"ot-trace-777"}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"svc":"opentax","key_match":`+strconv.FormatBool(appKey == "opentax-secret-key-999")+`,"echo":"`+appKey+`"}`)
	}))
	defer opentax.Close()

	a := approvalTestApp(t)
	a.cfg.Port = 19015
	handler := a.Handler()

	if err := a.vault.Save(&vault.VaultItem{Name: "gw_pass", Type: "secret"}, "gw-secret-pass-123", false); err != nil {
		t.Fatal(err)
	}
	if err := a.vault.Save(&vault.VaultItem{Name: "opentax_appkey", Type: "secret"}, "opentax-secret-key-999", false); err != nil {
		t.Fatal(err)
	}
	// Configure form replay login on the single gateway origin.
	gwOrigin := credential.Origin(gatewayURL)
	if err := a.store.SaveSite(&sitecfg.Site{
		Origin: gwOrigin,
		Name:   "openxsb-gw",
		Method: sitecfg.MethodForm,
		Form: sitecfg.FormLogin{
			Mode:     "replay",
			LoginURL: gatewayURL + "/login",
			Request: &sitecfg.LoginRequest{
				Method:  "POST",
				URL:     gatewayURL + "/do-login",
				Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				Body:    "password={{secret.gw_pass}}&csrf={{csrf}}",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Create gateway env-service + opentax env-service (with a prod entry that must be blocked).
	gwSvc := &execution.EnvService{
		Name:       "openxsb-web",
		DefaultEnv: "test",
		Envs: []execution.EnvEntry{
			{Key: "test", Label: "测试环境", BaseURL: gatewayURL},
			{Key: "prod", Label: "生产环境", BaseURL: "https://prod.openxsb.invalid"},
		},
	}
	taxSvc := &execution.EnvService{
		Name:       "opentax",
		DefaultEnv: "test",
		Envs: []execution.EnvEntry{
			{Key: "test", Label: "测试环境", BaseURL: opentax.URL},
		},
	}
	for _, sv := range []*execution.EnvService{gwSvc, taxSvc} {
		if err := a.store.SaveEnvService(sv); err != nil {
			t.Fatal(err)
		}
	}

	gwTool := &execution.Tool{
		Name:     "openxsb_test_http",
		Title:    "OpenXSB 测试直调",
		Method:   "HTTP",
		Approval: "off",
		Headers:  map[string]string{"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
		Config: execution.ToolConfig{
			GenericHTTP: &execution.GenericHTTPConfig{
				AllowedServices:     []string{"openxsb-web"},
				AllowedMethods:      []string{"GET", "POST"},
				AllowedPathPrefixes: []string{"/socinsweb/", "/iitanalysis/", "/ptsshweb/"},
			},
		},
	}
	taxTool := &execution.Tool{
		Name:     "opentax_http",
		Title:    "OpenTax 直调",
		Method:   "HTTP",
		Approval: "off",
		Headers:  map[string]string{"appKey": "{{secret.opentax_appkey}}"},
		Config: execution.ToolConfig{
			GenericHTTP: &execution.GenericHTTPConfig{
				AllowedServices: []string{"opentax"},
			},
		},
	}
	for _, tl := range []*execution.Tool{gwTool, taxTool} {
		if err := a.tools().Persist(tl); err != nil {
			t.Fatal(err)
		}
	}

	// Flow calling openxsb_test_http (passes through 500 envelope cleanly without failing the flow).
	flowTool := &execution.Tool{
		Name:     "flow_calls_generic",
		Method:   "FLOW",
		Approval: "off",
		Config: execution.ToolConfig{
			Flow: &execution.FlowConfig{
				Steps: []execution.FlowStep{
					{ID: "s_ok", Kind: "tool", ToolName: "openxsb_test_http", Args: map[string]any{"env": "test", "method": "GET", "uri": "/iitanalysis/api/stat"}},
					{ID: "s_err", Kind: "tool", ToolName: "openxsb_test_http", Args: map[string]any{"env": "test", "method": "POST", "uri": "/ptsshweb/api/err", "body": "{}"}},
					{ID: "s_js", Kind: "script", Runtime: "builtin_js", Code: `function main(input, steps) {
						var direct = callTool("openxsb_test_http", { env: "test", method: "POST", uri: "/ptsshweb/api/err", body: "{}" });
						return { okTrace: steps.s_ok.traceId, errStatus: steps.s_err.status, errTrace: steps.s_err.traceId, jsStatus: direct.status };
					}`},
				},
			},
		},
	}
	if err := a.tools().Persist(flowTool); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SavePack(&store.Pack{
		Name:    "generic_pack",
		Enabled: true,
		ToolIDs: []int64{gwTool.ID, taxTool.ID, flowTool.ID},
	}); err != nil {
		t.Fatal(err)
	}
	a.store.SetSetting("mcp_mode", mcp.ModeFlat)

	// Seed stale cookie on the single gateway origin to trigger automatic relogin.
	gwParsed, _ := url.Parse(gatewayURL)
	a.store.ReplaceCookies([]execution.Cookie{
		{Name: "ucSsoToken", Value: "expired-sso-tok-111111", Domain: gwParsed.Hostname(), Path: "/"},
		{Name: "xsrf-token", Value: "xsrf-initial-777777", Domain: gwParsed.Hostname(), Path: "/"},
	})

	mc := &recTestClient{t: t, handler: handler}
	mc.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "ghttp-test"}})

	// 1) Concurrent calls across /socinsweb/ and /iitanalysis/ collapse relogin to 1.
	mc1 := &recTestClient{t: t, handler: handler, sid: mc.sid, id: 100}
	mc2 := &recTestClient{t: t, handler: handler, sid: mc.sid, id: 200}
	var wg sync.WaitGroup
	var out1, out2 string
	var bad1, bad2 bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		out1, bad1 = mc1.tool("openxsb_test_http", map[string]any{
			"env": "test", "method": "POST", "uri": "/socinsweb/tms/list?customerId=9", "body": `{"pageNo":1}`,
		})
	}()
	go func() {
		defer wg.Done()
		out2, bad2 = mc2.tool("openxsb_test_http", map[string]any{
			"env": "test", "method": "GET", "uri": "/iitanalysis/api/stat",
		})
	}()
	wg.Wait()
	if bad1 || bad2 {
		t.Fatalf("concurrent calls failed: bad1=%v out1=%s bad2=%v out2=%s", bad1, out1, bad2, out2)
	}
	if a.loginRuntime().ReloginCount(gwOrigin) != 1 || loginHits.Load() != 1 {
		t.Fatalf("expected relogin collapsed to 1, got count=%d hits=%d", a.loginRuntime().ReloginCount(gwOrigin), loginHits.Load())
	}
	if sawTraceOutbound.Load() {
		t.Fatal("outbound request unexpectedly carried traceId/rpcId header")
	}
	if !strings.Contains(out1, "gw-socins-trace-001") || !strings.Contains(out2, "gw-iit-trace-002") {
		t.Fatalf("missing server traceId in envelopes: out1=%s out2=%s", out1, out2)
	}
	if strings.Contains(out1, "never-expose-cookie-123") || strings.Contains(out1, "relogged-sso-tok-654321") {
		t.Fatalf("envelope leaked cookie: %s", out1)
	}
	mu.Lock()
	xsrfSeen := lastXSRF
	mu.Unlock()
	if xsrfSeen != "xsrf-relogged-888888" {
		t.Fatalf("expected refreshed xsrf-token header, got %q", xsrfSeen)
	}

	// 2) 500 returns isError=true WITH full envelope & server traceId.
	errOut, isErr := mc.tool("openxsb_test_http", map[string]any{"env": "test", "method": "POST", "uri": "/ptsshweb/api/err", "body": "{}"})
	if !isErr || !strings.Contains(errOut, `"status":500`) || !strings.Contains(errOut, "gw-pts-trace-500") {
		t.Fatalf("unexpected 500 MCP result: isErr=%v out=%s", isErr, errOut)
	}

	// 3) Blocked prod & blocked path return errors and are audited.
	if bOut, bErr := mc.tool("openxsb_test_http", map[string]any{"env": "prod", "method": "GET", "uri": "/socinsweb/tms/list"}); !bErr || !strings.Contains(bOut, "生产环境") {
		t.Fatalf("prod call not blocked: isErr=%v out=%s", bErr, bOut)
	}
	if bOut, bErr := mc.tool("openxsb_test_http", map[string]any{"env": "test", "method": "GET", "uri": "/xinsbmanage/admin"}); !bErr || !strings.Contains(bOut, "前缀白名单") {
		t.Fatalf("disallowed prefix not blocked: isErr=%v out=%s", bErr, bOut)
	}

	// 4) Independent service opentax with Vault secret header scrubbed from result.
	taxOut, taxErr := mc.tool("opentax_http", map[string]any{"env": "test", "method": "GET", "uri": "/tax/info"})
	if taxErr || !strings.Contains(taxOut, `"key_match":true`) || !strings.Contains(taxOut, "ot-trace-777") || strings.Contains(taxOut, "opentax-secret-key-999") {
		t.Fatalf("unexpected opentax result: err=%v out=%s", taxErr, taxOut)
	}

	// 5) FLOW tool receives 200 and 500 envelopes cleanly without aborting.
	flowOut, flowErr := mc.tool("flow_calls_generic", map[string]any{})
	if flowErr || !strings.Contains(flowOut, "gw-iit-trace-002") || !strings.Contains(flowOut, "gw-pts-trace-500") || !strings.Contains(flowOut, `"jsStatus": 500`) {
		t.Fatalf("unexpected flow result: err=%v out=%s", flowErr, flowOut)
	}

	// 6) Oversized JSON triggers read_tool_result snapshot paging.
	bigOut, bigErr := mc.tool("openxsb_test_http", map[string]any{"env": "test", "method": "GET", "uri": "/socinsweb/api/big"})
	if bigErr || !strings.Contains(bigOut, `"result_id"`) {
		t.Fatalf("expected oversized response result_id: err=%v len=%d", bigErr, len(bigOut))
	}
	var bigEnv map[string]any
	if err := json.Unmarshal([]byte(bigOut), &bigEnv); err != nil {
		t.Fatal(err)
	}
	chunkOut, chunkErr := mc.tool(mcp.ReadResultTool, map[string]any{"result_id": bigEnv["result_id"], "path": "/tag", "offset": 0})
	if chunkErr || !strings.Contains(chunkOut, "big-ok") {
		t.Fatalf("read_tool_result failed: err=%v out=%s", chunkErr, chunkOut)
	}

	// 7) Audit entries exist in mw_audit and contain no plaintext cookies or secrets.
	auditResp := consoleListResponse(handler, http.MethodGet, "/api/middleware/audit?page=1", "")
	auditPage := decodeConsoleList[pagination.Result[store.AuditEntry]](t, auditResp)
	if auditPage.Total < 6 {
		t.Fatalf("expected >= 6 audit entries, got %d", auditPage.Total)
	}
	auditBody := auditResp.Body.String()
	if strings.Contains(auditBody, "relogged-sso-tok-654321") || strings.Contains(auditBody, "opentax-secret-key-999") || strings.Contains(auditBody, "xsrf-relogged-888888") {
		t.Fatalf("audit API leaked secret/cookie: %s", auditBody)
	}
	if !strings.Contains(auditBody, "http:openxsb-web/test") || !strings.Contains(auditBody, "gw-socins-trace-001") {
		t.Fatalf("audit missing generic HTTP target or traceId: %s", auditBody)
	}

	// 8) /api/sites links only allowed (non-prod) origins; /api/env-services lists bound_tools.
	var sitesResp []struct {
		Origin   string
		Tools    []string
		ToolEnvs map[string]struct {
			Service string
			Envs    []string
		} `json:"tool_envs"`
	}
	requireApprovalAPIResponse(t, envAPIRequest(t, handler, http.MethodGet, "/api/sites", nil), http.StatusOK, &sitesResp)
	foundGW, prodLinked := false, false
	for _, s := range sitesResp {
		if s.Origin == gwOrigin {
			foundGW = true
			if !slices.Contains(s.Tools, "openxsb_test_http") || !slices.Equal(s.ToolEnvs["openxsb_test_http"].Envs, []string{"test"}) {
				t.Fatalf("gateway site association wrong: %+v", s)
			}
		}
		if s.Origin == "https://prod.openxsb.invalid" {
			if slices.Contains(s.Tools, "openxsb_test_http") || len(s.ToolEnvs) > 0 {
				prodLinked = true
			}
		}
	}
	if !foundGW || prodLinked {
		t.Fatalf("expected gateway site linked and prod site unlinked from test-only tool: foundGW=%v prodLinked=%v", foundGW, prodLinked)
	}

	// 9) Console GET /api/tools/{id} returns env_services; POST /api/tools/{id}/run executes.
	var toolDetail struct {
		EnvServices []*execution.EnvService `json:"env_services"`
	}
	requireApprovalAPIResponse(t, envAPIRequest(t, handler, http.MethodGet, "/api/tools/"+itoa64(gwTool.ID), nil), http.StatusOK, &toolDetail)
	if len(toolDetail.EnvServices) != 1 || toolDetail.EnvServices[0].Name != "openxsb-web" {
		t.Fatalf("GET /api/tools/{id} env_services = %+v", toolDetail.EnvServices)
	}
	var runRes execution.CallResult
	requireApprovalAPIResponse(t, envAPIRequest(t, handler, http.MethodPost, "/api/tools/"+itoa64(gwTool.ID)+"/run", map[string]any{
		"args": map[string]any{"env": "test", "method": "GET", "uri": "/socinsweb/tms/list"},
	}), http.StatusOK, &runRes)
	if runRes.Status != 200 || runRes.TraceID != "gw-socins-trace-001" {
		t.Fatalf("console run unexpected result: %+v", runRes)
	}

	// 10) Export & Import round-trip preserves GenericHTTP config without creating placeholder site.
	exported, err := a.transfer().Export()
	if err != nil {
		t.Fatal(err)
	}
	a2 := approvalTestApp(t)
	if _, err := a2.transfer().Import(exported); err != nil {
		t.Fatal(err)
	}
	imported, err := a2.store.GetToolByName("openxsb_test_http")
	if err != nil || imported.Config.GenericHTTP == nil || !slices.Equal(imported.Config.GenericHTTP.AllowedServices, []string{"openxsb-web"}) {
		t.Fatalf("imported generic HTTP tool wrong: %+v %v", imported, err)
	}
	for _, s := range a2.store.ListSites() {
		if strings.Contains(s.Origin, "env-http") {
			t.Fatalf("placeholder URL leaked into sites table: %+v", s)
		}
	}

	// 11) Renaming & deleting env_service updates GenericHTTP AllowedServices & DefaultService.
	gwSvc.Name = "openxsb-gw"
	if err := a.store.SaveEnvService(gwSvc); err != nil {
		t.Fatal(err)
	}
	renamed, _ := a.store.GetTool(gwTool.ID)
	if !slices.Equal(renamed.Config.GenericHTTP.AllowedServices, []string{"openxsb-gw"}) {
		t.Fatalf("rename did not cascade to generic_http: %+v", renamed.Config.GenericHTTP)
	}
	if err := a.store.DeleteEnvService(gwSvc.ID); err != nil {
		t.Fatal(err)
	}
	deleted, _ := a.store.GetTool(gwTool.ID)
	if len(deleted.Config.GenericHTTP.AllowedServices) != 0 {
		t.Fatalf("delete did not cascade to generic_http: %+v", deleted.Config.GenericHTTP)
	}
}

func TestGenericHTTPProdApprovalCommitValid(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header()["traceId"] = []string{"prod-trace-1"}
		io.WriteString(w, `{"path":"`+r.URL.Path+`"}`)
	}))
	defer srv.Close()

	a := approvalTestApp(t)
	a.cfg.Port = 19016
	origin := "http://127.0.0.1:" + strconv.Itoa(a.cfg.Port)
	if err := a.store.SaveEnvService(&execution.EnvService{
		Name: "prod-svc",
		Envs: []execution.EnvEntry{{Key: "prod", Label: "生产环境", BaseURL: srv.URL}},
	}); err != nil {
		t.Fatal(err)
	}
	// Saving allow_prod=true with approval=off must be rejected.
	badTool := &execution.Tool{
		Name:     "bad_prod_http",
		Method:   "HTTP",
		Approval: "off",
		Config: execution.ToolConfig{
			GenericHTTP: &execution.GenericHTTPConfig{AllowedServices: []string{"prod-svc"}, AllowProd: true},
		},
	}
	if err := a.tools().Persist(badTool); err == nil {
		t.Fatal("expected persist of allow_prod=true approval=off to fail")
	}

	prodTool := &execution.Tool{
		Name:     "prod_http",
		Method:   "HTTP",
		Approval: "always",
		Config: execution.ToolConfig{
			GenericHTTP: &execution.GenericHTTPConfig{AllowedServices: []string{"prod-svc"}, AllowProd: true},
		},
	}
	if err := a.tools().Persist(prodTool); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SavePack(&store.Pack{Name: "prod_pack", Enabled: true, ToolIDs: []int64{prodTool.ID}}); err != nil {
		t.Fatal(err)
	}
	a.store.SetSetting("mcp_mode", mcp.ModeFlat)

	mc := &recTestClient{t: t, handler: a.Handler()}
	mc.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "prod-test"}})
	done := make(chan struct {
		text string
		bad  bool
	}, 1)
	go func() {
		txt, bad := mc.tool("prod_http", map[string]any{"env": "prod", "method": "GET", "uri": "/api/check", "operation_note": "排查生产"})
		done <- struct {
			text string
			bad  bool
		}{txt, bad}
	}()
	pending := pendingApprovals(t, a, 1)[0]
	if pending.Preview.URL != srv.URL+"/api/check" {
		t.Fatalf("pending preview URL = %q", pending.Preview.URL)
	}
	wDec := approvalAPIRequest(t, a.Handler(), http.MethodPost, "/api/approvals/"+itoa64(pending.ID)+"/decide", origin, "application/json", map[string]any{
		"nonce":        pending.Nonce,
		"action":       "approve",
		"preview_hash": pending.PreviewHash,
	})
	requireApprovalAPIResponse(t, wDec, http.StatusOK, nil)
	reply := <-done
	if reply.bad || !strings.Contains(reply.text, "prod-trace-1") || hits.Load() != 1 {
		t.Fatalf("unexpected prod reply: bad=%v text=%s hits=%d", reply.bad, reply.text, hits.Load())
	}
}
