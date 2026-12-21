package console

import (
	"action2mcp/internal/analysis"
	"action2mcp/internal/catalog"
	"action2mcp/internal/execution"
	"action2mcp/internal/invoke"
	"action2mcp/internal/mcp"
	"action2mcp/internal/mcpserver"
	"action2mcp/internal/middleware"
	"action2mcp/internal/mwconfig"
	"action2mcp/internal/mwtools"
	"action2mcp/internal/store"
	"action2mcp/internal/transfer"
	"action2mcp/internal/vault"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestMiddlewareRedisDBsHTTPRoundTrip(t *testing.T) {
	st, err := store.OpenStore(filepath.Join(t.TempDir(), "a2m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	v, err := vault.OpenVault(st.DB(), filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	mws := mwtools.New(mwtools.Options{Repository: st, Secrets: v, Drivers: &middleware.Drivers{}})
	s := New(Options{
		Port: 1, Store: st, Vault: v, Sessions: &mcp.Manager{}, Quit: make(chan struct{}),
		Status:       func() any { return nil },
		Shutdown:     func() {},
		Exit:         func() {},
		Browser:      func() Browser { return nil },
		Login:        func() Login { return nil },
		Engine:       func() *execution.Engine { return nil },
		Analysis:     func() *analysis.Service { return nil },
		Middlewares:  func() *mwtools.Service { return mws },
		Approvals:    func() *invoke.Gateway { return nil },
		Transfer:     func() *transfer.Service { return nil },
		Tools:        func() *catalog.Service { return nil },
		MCPServer:    func() *mcpserver.Server { return mcpserver.New(mcpserver.Options{}) },
		ToolsChanged: func() {},
		DropDriver:   func(int64) {},
	})
	h := s.Handler()
	send := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Host = "127.0.0.1"
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Create Redis middleware with explicit DB 0 and DB 2 descriptions.
	createBody := `{"name":"cache_main","type":"redis","config":{"host":"127.0.0.1","port":6379,"redis_mode":"standalone","redis_dbs":[{"db":0,"description":"会话"},{"db":2,"description":"订单防重锁"}],"perms":{"read":true}}}`
	w := send(http.MethodPost, "/api/middleware", createBody)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/middleware = %d %s", w.Code, w.Body.String())
	}
	var created mwView
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if len(created.Config.RedisDBs) != 2 || created.Config.RedisDBs[0].DB != 0 || created.Config.RedisDBs[1].DB != 2 || !strings.Contains(created.Summary, "仅限 DB 库：DB 0：会话、DB 2：订单防重锁") {
		t.Fatalf("created view = %+v", created)
	}

	// GET lists the persisted redis_dbs.
	w = send(http.MethodGet, "/api/middleware", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"db":0`) || !strings.Contains(w.Body.String(), `"订单防重锁"`) {
		t.Fatalf("GET /api/middleware = %d %s", w.Code, w.Body.String())
	}

	// PUT updates redis_dbs and clears legacy database field.
	putBody := `{"name":"cache_main","type":"redis","config":{"host":"127.0.0.1","port":6379,"redis_mode":"standalone","database":"","redis_dbs":[{"db":5,"description":"限流"}],"perms":{"read":true}}}`
	w = send(http.MethodPut, fmt.Sprintf("/api/middleware/%d", created.ID), putBody)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT /api/middleware = %d %s", w.Code, w.Body.String())
	}
	stored, err := st.GetMiddleware(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Config.Database != "" || len(stored.Config.RedisDBs) != 1 || stored.Config.RedisDBs[0] != (mwconfig.RedisDB{DB: 5, Description: "限流"}) {
		t.Fatalf("stored config = %+v", stored.Config)
	}

	// Reject duplicate DB and cluster non-zero DB.
	for _, bad := range []struct {
		name string
		body string
		want string
	}{
		{"dup", `{"name":"bad_dup","type":"redis","config":{"host":"127.0.0.1","redis_dbs":[{"db":1},{"db":1}]}}`, "重复"},
		{"cluster", `{"name":"bad_cluster","type":"redis","config":{"addrs":"127.0.0.1:7000","redis_mode":"cluster","redis_dbs":[{"db":2}]}}`, "Cluster"},
	} {
		w = send(http.MethodPost, "/api/middleware", bad.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), bad.want) {
			t.Fatalf("%s POST = %d %s, want 400 containing %q", bad.name, w.Code, w.Body.String(), bad.want)
		}
	}
}
