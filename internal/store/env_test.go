package store

import (
	"action2mcp/internal/domain"
	"action2mcp/internal/execution"
	"path/filepath"
	"testing"
)

func TestStoreEnvServicesCRUDRenameDeleteAndBind(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "a2m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB().Close()

	sv := &execution.EnvService{
		Name:        "order-svc",
		Description: "订单中心",
		DefaultEnv:  "test",
		Envs: []execution.EnvEntry{
			{Key: "dev", Label: "开发", BaseURL: "http://10.0.1.5:8080"},
			{Key: "test", Label: "测试", BaseURL: "http://test-order.internal"},
			{Key: "prod", Label: "生产", BaseURL: "https://order.example.com"},
		},
	}
	if err := st.SaveEnvService(sv); err != nil {
		t.Fatal(err)
	}
	if sv.ID == 0 {
		t.Fatal("expected non-zero ID")
	}

	// All env base URLs must be registered in 登录中心 (sites) outside transaction without deadlock
	for _, wantOrigin := range []string{"http://10.0.1.5:8080", "http://test-order.internal", "https://order.example.com"} {
		if site := st.SiteByOrigin(wantOrigin); site == nil {
			t.Fatalf("missing site for %s", wantOrigin)
		}
	}

	// Create tools: t1 has conflicting param "env", t2 is normal unbound tool
	t1 := &execution.Tool{
		Name:     "query_env_log",
		Method:   "POST",
		URL:      "https://order.example.com/api/logs",
		Approval: "always",
		Params:   []domain.Param{{Name: "env", Type: "string", Required: true}},
	}
	t2 := &execution.Tool{
		Name:   "get_order",
		Method: "GET",
		URL:    "https://order.example.com/api/orders/1",
	}
	if err := st.SaveTool(t1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTool(t2); err != nil {
		t.Fatal(err)
	}

	n, err := st.BindToolsToEnvService(sv.ID, []int64{t1.ID, t2.ID})
	if err != nil || n != 2 {
		t.Fatalf("BindToolsToEnvService n=%d err=%v", n, err)
	}
	got1, _ := st.GetTool(t1.ID)
	got2, _ := st.GetTool(t2.ID)
	if got1.Config.EnvService != "order-svc" || got1.Config.EnvParam != "target_env" || got1.Approval != "always" {
		t.Fatalf("unexpected t1 after bind: %+v", got1)
	}
	if got2.Config.EnvService != "order-svc" || got2.Config.EnvParam != "" {
		t.Fatalf("unexpected t2 after bind: %+v", got2)
	}
	rev1, rev2 := got1.Rev, got2.Rev

	// Rename service -> bound tools automatically updated & rev bumped
	sv.Name = "order-v2"
	if err := st.SaveEnvService(sv); err != nil {
		t.Fatal(err)
	}
	got1, _ = st.GetTool(t1.ID)
	got2, _ = st.GetTool(t2.ID)
	if got1.Config.EnvService != "order-v2" || got1.Rev <= rev1 || got2.Config.EnvService != "order-v2" || got2.Rev <= rev2 {
		t.Fatalf("rename did not cascade to tools: t1=%+v t2=%+v", got1, got2)
	}

	// Delete service -> bound tools cleanly unbound, original URL intact
	if err := st.DeleteEnvService(sv.ID); err != nil {
		t.Fatal(err)
	}
	got1, _ = st.GetTool(t1.ID)
	got2, _ = st.GetTool(t2.ID)
	if got1.Config.EnvService != "" || got1.URL != "https://order.example.com/api/logs" {
		t.Fatalf("delete did not unbind t1 cleanly: %+v", got1)
	}
	if got2.Config.EnvService != "" || got2.URL != "https://order.example.com/api/orders/1" {
		t.Fatalf("delete did not unbind t2 cleanly: %+v", got2)
	}
	list, err := st.ListEnvServices()
	if err != nil || len(list) != 0 {
		t.Fatalf("ListEnvServices after delete = %v, err=%v", list, err)
	}
}
