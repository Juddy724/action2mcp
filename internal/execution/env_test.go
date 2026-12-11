package execution

import (
	"action2mcp/internal/domain"
	"strings"
	"testing"
)

func TestNormalizeBaseURL(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"http://10.20.1.8:8080/order/", "http://10.20.1.8:8080/order", false},
		{"HTTP://LocalHost:80/", "http://localhost", false},
		{"https://Order.Company.COM:443/api/v1/", "https://order.company.com/api/v1", false},
		{"ws://127.0.0.1:9000/ws/", "ws://127.0.0.1:9000/ws", false},
		{"wss://sql.example.com:443/", "wss://sql.example.com", false},
		{"http://[::1]:8080/v1/", "http://[::1]:8080/v1", false},
		{"10.0.0.1:8080", "", true},
		{"ftp://example.com", "", true},
		{"http://user:pass@example.com", "", true},
		{"https://example.com/path?a=1", "", true},
		{"https://example.com/path#frag", "", true},
		{"https://", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeBaseURL(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeBaseURL(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("NormalizeBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEnvServiceNormalizeAndLookup(t *testing.T) {
	sv := &EnvService{
		Name: "  order-svc  ",
		Envs: []EnvEntry{
			{Key: "dev", Label: "线下开发", BaseURL: "http://10.0.1.5:8080/order/"},
			{Key: "prod", Label: "生产环境", BaseURL: "https://api.example.com:443/order"},
		},
	}
	if err := sv.Normalize(); err != nil {
		t.Fatal(err)
	}
	if sv.Name != "order-svc" || sv.DefaultEnv != "dev" {
		t.Fatalf("unexpected normalized service: %+v", sv)
	}
	if got, ok := sv.LookupEnv("PROD"); !ok || got.Key != "prod" {
		t.Fatalf("LookupEnv failed: %+v %v", got, ok)
	}

	dup := &EnvService{
		Name: "dup",
		Envs: []EnvEntry{
			{Key: "dev", BaseURL: "http://127.0.0.1:8080"},
			{Key: "DEV", BaseURL: "http://127.0.0.1:8081"},
		},
	}
	if err := dup.Normalize(); err == nil {
		t.Fatal("expected duplicate env key error")
	}

	badDef := &EnvService{
		Name:       "bad-def",
		DefaultEnv: "staging",
		Envs:       []EnvEntry{{Key: "dev", BaseURL: "http://127.0.0.1:8080"}},
	}
	if err := badDef.Normalize(); err == nil {
		t.Fatal("expected unknown default_env error")
	}
}

func TestRewriteToolURLAndOriginHeaders(t *testing.T) {
	svc := &EnvService{
		Name: "pay-svc",
		Envs: []EnvEntry{
			{Key: "dev", BaseURL: "http://10.0.1.3:8083"},
			{Key: "test", BaseURL: "http://test-gw.internal/pay"},
			{Key: "prod", BaseURL: "https://api.company.com/pay"},
		},
	}

	// Longest prefix match + boundary check: /pay matches /pay/charge, not /payment
	got, oldOrg, newOrg, err := RewriteToolURL("https://api.company.com/pay/v1/orders/{{id}}?x={{x}}", false, svc, svc.Envs[0])
	if err != nil {
		t.Fatal(err)
	}
	want := "http://10.0.1.3:8083/v1/orders/{{id}}?x={{x}}"
	if got != want || oldOrg != "https://api.company.com" || newOrg != "http://10.0.1.3:8083" {
		t.Fatalf("got=%q old=%q new=%q", got, oldOrg, newOrg)
	}

	// Switching from dev (no prefix) to test (with /pay prefix)
	got2, _, _, err := RewriteToolURL("http://10.0.1.3:8083/v1/charge", false, svc, svc.Envs[1])
	if err != nil || got2 != "http://test-gw.internal/pay/v1/charge" {
		t.Fatalf("got2=%q err=%v", got2, err)
	}

	// Query-only suffix on root target gets leading slash
	got3, _, _, err := RewriteToolURL("https://api.company.com/pay?ping=1", false, svc, svc.Envs[0])
	if err != nil || got3 != "http://10.0.1.3:8083/?ping=1" {
		t.Fatalf("got3=%q err=%v", got3, err)
	}

	// WebSocket scheme adaptation
	gotWS, _, _, err := RewriteToolURL("wss://api.company.com/pay/stream", true, svc, svc.Envs[0])
	if err != nil || gotWS != "ws://10.0.1.3:8083/stream" {
		t.Fatalf("gotWS=%q err=%v", gotWS, err)
	}

	// Fallback when tool URL origin is no longer in svc.Envs
	gotFallback, _, _, err := RewriteToolURL("https://legacy.company.com/v1/list", false, svc, svc.Envs[0])
	if err != nil || gotFallback != "http://10.0.1.3:8083/v1/list" {
		t.Fatalf("gotFallback=%q err=%v", gotFallback, err)
	}

	// Origin / Referer rewrite
	headers := map[string]string{
		"Origin":      "https://api.company.com",
		"Referer":     "https://api.company.com/pay/ui?tab=1",
		"X-Third-Url": "https://other.example.com",
	}
	RewriteOriginRefererHeaders(headers, svc, oldOrg, newOrg, svc.Envs[0])
	if headers["Origin"] != "http://10.0.1.3:8083" {
		t.Fatalf("Origin not rewritten: %q", headers["Origin"])
	}
	if headers["Referer"] != "http://10.0.1.3:8083/pay/ui?tab=1" {
		t.Fatalf("Referer not rewritten: %q", headers["Referer"])
	}
	if headers["X-Third-Url"] != "https://other.example.com" {
		t.Fatalf("unrelated header mutated: %q", headers["X-Third-Url"])
	}
}

func TestMatchEnvServiceLongestPrefix(t *testing.T) {
	pay := &EnvService{
		ID:   1,
		Name: "pay",
		Envs: []EnvEntry{{Key: "prod", BaseURL: "https://api.company.com/pay"}},
	}
	order := &EnvService{
		ID:   2,
		Name: "order",
		Envs: []EnvEntry{{Key: "prod", BaseURL: "https://api.company.com/order"}},
	}
	root := &EnvService{
		ID:   3,
		Name: "root",
		Envs: []EnvEntry{{Key: "prod", BaseURL: "https://api.company.com"}},
	}
	svcs := []*EnvService{root, pay, order}

	if got, _ := MatchEnvService(svcs, "https://api.company.com/pay/refund"); got == nil || got.Name != "pay" {
		t.Fatalf("expected pay, got %+v", got)
	}
	// /payment must NOT match /pay prefix, should fall back to root
	if got, _ := MatchEnvService(svcs, "https://api.company.com/payment/status"); got == nil || got.Name != "root" {
		t.Fatalf("expected root on boundary miss, got %+v", got)
	}
	// WS URL matches HTTP base URL
	if got, _ := MatchEnvService(svcs, "wss://api.company.com/order/ws"); got == nil || got.Name != "order" {
		t.Fatalf("expected order for wss URL, got %+v", got)
	}
}

func TestVaultPrefixURLAndSegmentedEncoding(t *testing.T) {
	tool := &Tool{
		Name:   "cfg_base_tool",
		Method: "GET",
		URL:    "{{cfg.dev_base}}/orders/{{id}}?q={{q}}",
		Params: []domain.Param{
			{Name: "id", Type: "string", Required: true},
			{Name: "q", Type: "string", Required: true},
		},
	}
	if err := tool.Normalize(); err != nil {
		t.Fatalf("cfg prefix URL rejected: %v", err)
	}
	_, u, _, _, err := tool.RenderWith(map[string]any{"id": "a/b c", "q": "x y"}, func(ref string) (string, error) {
		if ref == "cfg.dev_base" {
			return "http://10.1.2.3:8080", nil
		}
		return "", nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "http://10.1.2.3:8080/orders/a%2Fb%20c?q=x+y"
	if u != want {
		t.Fatalf("rendered URL = %q, want %q", u, want)
	}

	// Non-cfg placeholder at start must be rejected
	bad := &Tool{Name: "ssrf", Method: "GET", URL: "{{user_host}}/orders"}
	if err := bad.Normalize(); err == nil {
		t.Fatal("expected user placeholder URL prefix to be rejected")
	}

	// Binding EnvService with {{cfg.*}} prefix must be rejected
	badCombo := &Tool{Name: "combo", Method: "GET", URL: "{{cfg.dev_base}}/orders", Config: ToolConfig{EnvService: "svc"}}
	if err := badCombo.Normalize(); err == nil {
		t.Fatal("expected cfg prefix + EnvService combo to be rejected")
	}

	// FLOW tool cannot bind EnvService
	if err := ValidateToolConfig("FLOW", ToolConfig{EnvService: "svc", Flow: &FlowConfig{Steps: []FlowStep{{ID: "s1", Kind: "script", Code: "1"}}}}, false); err == nil {
		t.Fatal("expected FLOW EnvService validation error")
	}
}

func TestMcpInputSchemaAndApprovalParamsWithEnv(t *testing.T) {
	svc := &EnvService{
		Name:        "order-svc",
		Description: "订单服务",
		DefaultEnv:  "test",
		Envs: []EnvEntry{
			{Key: "dev", Label: "线下开发", BaseURL: "http://10.0.1.5:8080"},
			{Key: "test", Label: "测试环境", BaseURL: "http://test-order.internal"},
			{Key: "prod", Label: "生产环境", BaseURL: "https://order.example.com"},
		},
	}
	eng := New(Options{
		EnvService: func(name string) *EnvService {
			if name == "order-svc" {
				return svc
			}
			return nil
		},
	})
	bound := &Tool{
		Name:     "get_order",
		Method:   "GET",
		URL:      "https://order.example.com/api/orders/{{id}}",
		Approval: "off",
		Params:   []domain.Param{{Name: "id", Type: "string", Required: true}},
		Config:   ToolConfig{EnvService: "order-svc"},
	}
	schema := eng.McpInputSchema(bound)
	props := schema["properties"].(map[string]any)
	envProp, ok := props["env"].(map[string]any)
	if !ok {
		t.Fatalf("missing env property in schema: %+v", props)
	}
	if envProp["default"] != "test" {
		t.Fatalf("env default = %v, want test", envProp["default"])
	}
	desc, _ := envProp["description"].(string)
	if strings.Contains(desc, "10.0.1.5") || strings.Contains(desc, "order.example.com") {
		t.Fatalf("McpInputSchema leaked real URL: %s", desc)
	}
	apParams := eng.ApprovalParams(bound, map[string]any{"id": "1"}, nil)
	if len(apParams) != 2 || apParams[1].Name != "env" || apParams[1].Default != "test" {
		t.Fatalf("ApprovalParams = %+v", apParams)
	}

	// Legacy unbound tool schema remains unchanged
	unbound := &Tool{
		Name:   "legacy_tool",
		Method: "GET",
		URL:    "https://legacy.example.com/api",
		Params: []domain.Param{{Name: "id", Type: "string", Required: true}},
	}
	legacySchema := eng.McpInputSchema(unbound)
	if _, exists := legacySchema["properties"].(map[string]any)["env"]; exists {
		t.Fatal("unbound tool schema must not contain env parameter")
	}
}
