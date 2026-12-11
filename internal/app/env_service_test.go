package app

import (
	"action2mcp/internal/domain"
	"action2mcp/internal/execution"
	"action2mcp/internal/recording"
	"action2mcp/internal/store"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func envAPIRequest(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return approvalAPIRequest(t, handler, method, path, "http://127.0.0.1", "application/json", body)
}

func TestMultiEnvSamePackMultiDomainAndHTTPCompatibility(t *testing.T) {
	var userDevHits, userProdHits, orderDevHits, orderProdHits atomic.Int32
	var lastOrderDevOrigin, lastOrderDevReferer, lastOrderDevCookie string

	userDev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userDevHits.Add(1)
		io.WriteString(w, `{"env":"dev","svc":"user","path":"`+r.URL.Path+`"}`)
	}))
	defer userDev.Close()

	userProd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userProdHits.Add(1)
		io.WriteString(w, `{"env":"prod","svc":"user","path":"`+r.URL.Path+`"}`)
	}))
	defer userProd.Close()

	orderDev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orderDevHits.Add(1)
		lastOrderDevOrigin = r.Header.Get("Origin")
		lastOrderDevReferer = r.Header.Get("Referer")
		lastOrderDevCookie = r.Header.Get("Cookie")
		io.WriteString(w, `{"env":"dev","svc":"order","path":"`+r.URL.Path+`"}`)
	}))
	defer orderDev.Close()

	orderProd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orderProdHits.Add(1)
		io.WriteString(w, `{"env":"prod","svc":"order","path":"`+r.URL.Path+`"}`)
	}))
	defer orderProd.Close()

	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.Browser = "missing-approval-test-browser"
	defer a.Shutdown()
	handler := a.Handler()

	// 1. Create two service mappings via console API (pure http:// servers; orderProd uses /gw prefix)
	w := envAPIRequest(t, handler, http.MethodPost, "/api/env-services", map[string]any{
		"name":        "user-svc",
		"description": "用户服务",
		"default_env": "dev",
		"envs": []map[string]any{
			{"key": "dev", "label": "线下开发", "base_url": userDev.URL},
			{"key": "prod", "label": "线上生产", "base_url": userProd.URL},
		},
	})
	var userSvc execution.EnvService
	requireApprovalAPIResponse(t, w, http.StatusOK, &userSvc)

	w = envAPIRequest(t, handler, http.MethodPost, "/api/env-services", map[string]any{
		"name":        "order-svc",
		"description": "订单服务",
		"default_env": "dev",
		"envs": []map[string]any{
			{"key": "dev", "label": "线下开发", "base_url": orderDev.URL},
			{"key": "prod", "label": "线上生产", "base_url": orderProd.URL + "/gw"},
		},
	})
	var orderSvc execution.EnvService
	requireApprovalAPIResponse(t, w, http.StatusOK, &orderSvc)

	// 2. Seed per-origin cookies so we can verify cookie isolation across environments
	uOrderDev, _ := url.Parse(orderDev.URL)
	uOrderProd, _ := url.Parse(orderProd.URL)
	a.store.SaveCookies([]execution.Cookie{
		{Name: "sid", Value: "dev-cookie-secret", Domain: uOrderDev.Hostname(), Path: "/"},
		{Name: "other_sid", Value: "prod-cookie-secret", Domain: uOrderProd.Hostname(), Path: "/"},
	})
	// Note: uOrderDev and uOrderProd share 127.0.0.1 host; test distinct cookie path isolation as well:
	a.store.ReplaceCookies([]execution.Cookie{
		{Name: "dev_token", Value: "dev-secret-123456", Domain: "127.0.0.1", Path: "/api/orders"},
		{Name: "prod_token", Value: "prod-secret-123456", Domain: "127.0.0.1", Path: "/gw/api/orders"},
	})

	// 3. Create tools in the same pack pointing to different base URLs + one legacy unbound tool
	getUser := &execution.Tool{
		Name:   "get_user",
		Title:  "查用户",
		Method: "GET",
		URL:    userProd.URL + "/api/users/{{uid}}",
		Params: []domain.Param{{Name: "uid", Type: "string", Required: true}},
		Config: execution.ToolConfig{EnvService: "user-svc"},
	}
	getOrder := &execution.Tool{
		Name:   "get_order",
		Title:  "查订单",
		Method: "GET",
		URL:    orderProd.URL + "/gw/api/orders/{{oid}}",
		Headers: map[string]string{
			"Origin":  orderProd.URL,
			"Referer": orderProd.URL + "/gw/orders/ui?view=detail",
		},
		Params: []domain.Param{{Name: "oid", Type: "string", Required: true}},
		Config: execution.ToolConfig{EnvService: "order-svc"},
	}
	legacyTool := &execution.Tool{
		Name:   "legacy_user_ping",
		Title:  "老版本固定地址工具",
		Method: "GET",
		URL:    userDev.URL + "/legacy/ping",
	}
	for _, tl := range []*execution.Tool{getUser, getOrder, legacyTool} {
		if err := a.tools().Persist(tl); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.store.SavePack(&store.Pack{
		Name:    "客服查单",
		Enabled: true,
		ToolIDs: []int64{getUser.ID, getOrder.ID, legacyTool.ID},
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Verify MCP load_pack exposes env enum on bound tools, NOT on legacy tool, and hides real URLs
	mc := &recTestClient{t: t, handler: handler}
	mc.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "env-test"}})
	loadText, bad := mc.tool("load_pack", map[string]any{"pack": "客服查单"})
	if bad {
		t.Fatalf("load_pack failed: %s", loadText)
	}
	if strings.Contains(loadText, uOrderDev.Host) || strings.Contains(loadText, uOrderProd.Host) {
		t.Fatalf("load_pack leaked internal URL into schema: %s", loadText)
	}
	var loaded struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(loadText), &loaded); err != nil {
		t.Fatal(err)
	}
	for _, td := range loaded.Tools {
		props, _ := td.InputSchema["properties"].(map[string]any)
		switch td.Name {
		case "get_user", "get_order":
			envProp, ok := props["env"].(map[string]any)
			if !ok || envProp["default"] != "dev" {
				t.Fatalf("tool %s missing expected env schema: %+v", td.Name, props)
			}
		case "legacy_user_ping":
			if _, ok := props["env"]; ok {
				t.Fatalf("legacy tool must not expose env param: %+v", props)
			}
		}
	}

	// 5. Call both tools with env="dev" -> each routes to its own dev HTTP server!
	resUserDev, isErr := mc.tool("get_user", map[string]any{"env": "dev", "uid": "u1"})
	if isErr || !strings.Contains(resUserDev, `"env":"dev"`) || !strings.Contains(resUserDev, `/api/users/u1`) {
		t.Fatalf("get_user dev failed: isErr=%v body=%s", isErr, resUserDev)
	}
	resOrderDev, isErr := mc.tool("get_order", map[string]any{"env": "dev", "oid": "o9"})
	if isErr || !strings.Contains(resOrderDev, `"env":"dev"`) || !strings.Contains(resOrderDev, `/api/orders/o9`) {
		t.Fatalf("get_order dev failed: isErr=%v body=%s", isErr, resOrderDev)
	}
	if userDevHits.Load() != 1 || orderDevHits.Load() != 1 || userProdHits.Load() != 0 || orderProdHits.Load() != 0 {
		t.Fatalf("unexpected dev hit counts: uDev=%d oDev=%d uProd=%d oProd=%d", userDevHits.Load(), orderDevHits.Load(), userProdHits.Load(), orderProdHits.Load())
	}
	if lastOrderDevOrigin != orderDev.URL {
		t.Fatalf("Origin header not rewritten to dev: %q want %q", lastOrderDevOrigin, orderDev.URL)
	}
	if lastOrderDevReferer != orderDev.URL+"/gw/orders/ui?view=detail" {
		t.Fatalf("Referer header not rewritten to dev: %q", lastOrderDevReferer)
	}
	if !strings.Contains(lastOrderDevCookie, "dev_token=") || strings.Contains(lastOrderDevCookie, "prod_token=") {
		t.Fatalf("unexpected cookie for dev path: %q", lastOrderDevCookie)
	}

	// 6. Call both tools with env="prod" -> each routes to its own prod server (preserving /gw prefix for order)!
	resUserProd, isErr := mc.tool("get_user", map[string]any{"env": "prod", "uid": "u1"})
	if isErr || !strings.Contains(resUserProd, `"env":"prod"`) {
		t.Fatalf("get_user prod failed: isErr=%v body=%s", isErr, resUserProd)
	}
	resOrderProd, isErr := mc.tool("get_order", map[string]any{"env": "prod", "oid": "o9"})
	if isErr || !strings.Contains(resOrderProd, `"env":"prod"`) || !strings.Contains(resOrderProd, `/gw/api/orders/o9`) {
		t.Fatalf("get_order prod failed: isErr=%v body=%s", isErr, resOrderProd)
	}
	if userProdHits.Load() != 1 || orderProdHits.Load() != 1 {
		t.Fatalf("unexpected prod hit counts: uProd=%d oProd=%d", userProdHits.Load(), orderProdHits.Load())
	}

	// 7. Unknown env rejected cleanly before hitting any upstream
	resBad, isErr := mc.tool("get_order", map[string]any{"env": "staging", "oid": "o9"})
	if !isErr || !strings.Contains(resBad, "未知环境") {
		t.Fatalf("expected unknown env error, got isErr=%v body=%s", isErr, resBad)
	}

	// 8. Legacy unbound tool still works
	resLeg, isErr := mc.tool("legacy_user_ping", map[string]any{})
	if isErr || !strings.Contains(resLeg, `/legacy/ping`) {
		t.Fatalf("legacy tool failed: isErr=%v body=%s", isErr, resLeg)
	}

	// 9. Console GET /api/tools/{id} returns env_service + GET /api/env-services reports matched_unbound_tools
	unboundTool := &execution.Tool{
		Name:   "unbound_order_refund",
		Method: "POST",
		URL:    orderProd.URL + "/gw/api/refund",
	}
	if err := a.tools().Persist(unboundTool); err != nil {
		t.Fatal(err)
	}
	wTool := envAPIRequest(t, handler, http.MethodGet, "/api/tools/"+itoa64(getOrder.ID), nil)
	var toolDetail struct {
		Tool       execution.Tool        `json:"tool"`
		EnvService *execution.EnvService `json:"env_service"`
	}
	requireApprovalAPIResponse(t, wTool, http.StatusOK, &toolDetail)
	if toolDetail.EnvService == nil || toolDetail.EnvService.Name != "order-svc" {
		t.Fatalf("GET /api/tools/{id} missing env_service: %+v", toolDetail)
	}

	wSvcs := envAPIRequest(t, handler, http.MethodGet, "/api/env-services", nil)
	var views []struct {
		Name                string `json:"name"`
		BoundTools          []any  `json:"bound_tools"`
		MatchedUnboundTools []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"matched_unbound_tools"`
	}
	requireApprovalAPIResponse(t, wSvcs, http.StatusOK, &views)
	foundMatch := false
	for _, v := range views {
		if v.Name == "order-svc" {
			if len(v.BoundTools) != 1 || len(v.MatchedUnboundTools) != 1 || v.MatchedUnboundTools[0].Name != "unbound_order_refund" {
				t.Fatalf("unexpected order-svc view: %+v", v)
			}
			foundMatch = true
		}
	}
	if !foundMatch {
		t.Fatal("order-svc view missing")
	}

	// Batch bind matched tool via API
	wBind := envAPIRequest(t, handler, http.MethodPost, "/api/env-services/"+itoa64(orderSvc.ID)+"/bind-tools", map[string]any{
		"tool_ids": []int64{unboundTool.ID},
	})
	var bindRes struct {
		OK    bool `json:"ok"`
		Bound int  `json:"bound"`
	}
	requireApprovalAPIResponse(t, wBind, http.StatusOK, &bindRes)
	if !bindRes.OK || bindRes.Bound != 1 {
		t.Fatalf("bind-tools failed: %+v", bindRes)
	}

	// 10. Recording draft auto-fills env_service when URL matches
	recID, err := a.store.CreateRecording("rec", orderDev.URL)
	if err != nil {
		t.Fatal(err)
	}
	reqItem := &recording.Request{
		RecordingID: recID,
		Seq:         1,
		Method:      "GET",
		URL:         orderDev.URL + "/api/items?page=1",
	}
	if err := a.store.InsertRequest(reqItem); err != nil {
		t.Fatal(err)
	}
	wDraft := envAPIRequest(t, handler, http.MethodPost, "/api/requests/"+itoa64(reqItem.ID)+"/draft", map[string]any{"params": []any{}})
	var draft execution.Tool
	requireApprovalAPIResponse(t, wDraft, http.StatusOK, &draft)
	if draft.Config.EnvService != "order-svc" {
		t.Fatalf("draft did not auto-bind matching service: %+v", draft.Config)
	}

	// 11. Export & Import round-trip preserves EnvServices + tool bindings
	exported, err := a.transfer().Export()
	if err != nil {
		t.Fatal(err)
	}
	a2, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a2.cfg.Browser = "missing-approval-test-browser"
	defer a2.Shutdown()
	impRes, err := a2.transfer().Import(exported)
	if err != nil {
		t.Fatal(err)
	}
	if impRes.EnvServicesAdded != 2 {
		t.Fatalf("expected 2 imported env services, got %+v", impRes)
	}
	gotSvc, err := a2.store.GetEnvServiceByName("order-svc")
	if err != nil || len(gotSvc.Envs) != 2 {
		t.Fatalf("imported env service missing: %+v %v", gotSvc, err)
	}
	gotBound, err := a2.store.GetToolByName("get_order")
	if err != nil || gotBound.Config.EnvService != "order-svc" {
		t.Fatalf("imported tool lost EnvService binding: %+v %v", gotBound, err)
	}
}

func TestEnvServiceApprovalEditSwitchesTargetURL(t *testing.T) {
	var devHits, prodHits atomic.Int32
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		devHits.Add(1)
		io.WriteString(w, `{"target":"dev"}`)
	}))
	defer devSrv.Close()
	prodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prodHits.Add(1)
		io.WriteString(w, `{"target":"prod"}`)
	}))
	defer prodSrv.Close()

	a := approvalTestApp(t)
	a.cfg.Port = 19001
	approvalOrigin := "http://127.0.0.1:" + strconv.Itoa(a.cfg.Port)
	sv := &execution.EnvService{
		Name:       "billing",
		DefaultEnv: "dev",
		Envs: []execution.EnvEntry{
			{Key: "dev", BaseURL: devSrv.URL},
			{Key: "prod", BaseURL: prodSrv.URL},
		},
	}
	if err := a.store.SaveEnvService(sv); err != nil {
		t.Fatal(err)
	}
	tool := &execution.Tool{
		Name:     "create_charge",
		Method:   "POST",
		URL:      devSrv.URL + "/api/charges",
		Approval: "always",
		Body:     `{"amount":100}`,
		Config:   execution.ToolConfig{EnvService: "billing"},
	}
	if err := a.tools().Persist(tool); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SavePack(&store.Pack{Name: "billing_pack", Enabled: true, ToolIDs: []int64{tool.ID}}); err != nil {
		t.Fatal(err)
	}

	// Start MCP call targeting dev
	mc := &recTestClient{t: t, handler: a.Handler()}
	mc.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "approval-env"}})
	type callReply struct {
		text string
		bad  bool
	}
	done := make(chan callReply, 1)
	go func() {
		txt, bad := mc.tool("create_charge", map[string]any{"env": "dev", "operation_note": "测试扣款"})
		done <- callReply{txt, bad}
	}()

	pending := pendingApprovals(t, a, 1)[0]
	if pending.Preview.URL != devSrv.URL+"/api/charges" {
		t.Fatalf("pending preview URL = %q, want %q", pending.Preview.URL, devSrv.URL+"/api/charges")
	}

	// Approver switches env from dev -> prod in approval UI and previews + approves
	wPrev := approvalAPIRequest(t, a.Handler(), http.MethodPost, "/api/approvals/"+itoa64(pending.ID)+"/preview", approvalOrigin, "application/json", map[string]any{
		"nonce": pending.Nonce,
		"args":  map[string]any{"env": "prod"},
	})
	var prevOut struct {
		Preview     domain.RequestPreview `json:"preview"`
		PreviewHash string                `json:"preview_hash"`
	}
	requireApprovalAPIResponse(t, wPrev, http.StatusOK, &prevOut)
	if prevOut.Preview.URL != prodSrv.URL+"/api/charges" {
		t.Fatalf("edited preview URL = %q, want %q", prevOut.Preview.URL, prodSrv.URL+"/api/charges")
	}

	wDec := approvalAPIRequest(t, a.Handler(), http.MethodPost, "/api/approvals/"+itoa64(pending.ID)+"/decide", approvalOrigin, "application/json", map[string]any{
		"nonce":        pending.Nonce,
		"action":       "edit",
		"args":         map[string]any{"env": "prod"},
		"preview_hash": prevOut.PreviewHash,
	})
	requireApprovalAPIResponse(t, wDec, http.StatusOK, nil)

	reply := <-done
	if reply.bad || !strings.Contains(reply.text, `"target":"prod"`) {
		t.Fatalf("unexpected edited approval call result: bad=%v text=%s", reply.bad, reply.text)
	}
	if devHits.Load() != 0 || prodHits.Load() != 1 {
		t.Fatalf("hits dev=%d prod=%d, want 0 and 1", devHits.Load(), prodHits.Load())
	}
}

func TestLegacyA2MImportWithoutEnvServices(t *testing.T) {
	var hits atomic.Int32
	offlineSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, `{"legacy":"ok","path":"`+r.URL.Path+`"}`)
	}))
	defer offlineSrv.Close()

	legacyBundle := `{
		"format": "action2mcp",
		"version": 1,
		"exported_at": "2026-01-01T00:00:00Z",
		"note": "legacy bundle without env_services",
		"tools": [
			{
				"approval": "off",
				"name": "legacy_http_ping",
				"title": "旧版 HTTP 工具",
				"description": "兼容旧版导出的纯 HTTP 接口",
				"method": "GET",
				"url": "` + offlineSrv.URL + `/v1/ping",
				"headers": {},
				"body": "",
				"params": [],
				"cred_headers": []
			}
		],
		"packs": [
			{
				"name": "legacy_pack",
				"description": "旧工具包",
				"enabled": true,
				"tools": ["legacy_http_ping"]
			}
		]
	}`

	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.Browser = "missing-approval-test-browser"
	defer a.Shutdown()

	res, err := a.transfer().Import([]byte(legacyBundle))
	if err != nil {
		t.Fatalf("legacy import failed: %v", err)
	}
	if res.ToolsAdded != 1 || res.PacksAdded != 1 || res.EnvServicesAdded != 0 {
		t.Fatalf("unexpected legacy import result: %+v", res)
	}

	mc := &recTestClient{t: t, handler: a.Handler()}
	mc.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "legacy-test"}})
	loadOut, loadBad := mc.tool("load_pack", map[string]any{"pack": "legacy_pack"})
	if loadBad || !strings.Contains(loadOut, "legacy_http_ping") {
		t.Fatalf("load_pack legacy_pack failed: bad=%v out=%s", loadBad, loadOut)
	}
	_, listRes := mc.call("tools/list", map[string]any{})
	rawTools := listRes["result"].(map[string]any)["tools"].([]any)
	var legacyTool map[string]any
	for _, rt := range rawTools {
		if m, ok := rt.(map[string]any); ok && m["name"] == "legacy_http_ping" {
			legacyTool = m
			break
		}
	}
	if legacyTool == nil {
		t.Fatalf("legacy_http_ping not found in tools/list: %+v", rawTools)
	}
	inputSchema, _ := legacyTool["inputSchema"].(map[string]any)
	if props, ok := inputSchema["properties"].(map[string]any); ok {
		if _, hasEnv := props["env"]; hasEnv {
			t.Fatalf("unbound legacy tool unexpectedly got env property: %+v", props)
		}
	}

	out, bad := mc.tool("legacy_http_ping", map[string]any{})
	if bad || !strings.Contains(out, `"legacy":"ok"`) || hits.Load() != 1 {
		t.Fatalf("legacy tool call failed: bad=%v out=%s hits=%d", bad, out, hits.Load())
	}
}
