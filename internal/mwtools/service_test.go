package mwtools

import (
	"action2mcp/internal/execution"
	"action2mcp/internal/invoke"
	"action2mcp/internal/middleware"
	"action2mcp/internal/mwconfig"
	"action2mcp/internal/store"
	"action2mcp/internal/vault"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

type testFixture struct {
	store *store.Store
	vault *vault.Vault
}

// testService wires the real repository, vault and drivers. Login, engine and
// approvals are deliberately absent: native/catalog paths must not need them.
func testService(t *testing.T) (*Service, testFixture) {
	t.Helper()
	st, err := store.OpenStore(filepath.Join(t.TempDir(), "a2m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	v, err := vault.OpenVault(st.DB(), filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{Repository: st, Secrets: v, Drivers: &middleware.Drivers{},
		Cookies:   func(string) ([]execution.Cookie, string) { return nil, "" },
		Login:     func() Login { t.Fatal("login runtime used"); return nil },
		Engine:    func() *execution.Engine { t.Fatal("execution engine used"); return nil },
		Approvals: func() *invoke.Gateway { t.Fatal("approval gateway used"); return nil }})
	return s, testFixture{st, v}
}

func privateTestValue(t *testing.T) string {
	t.Helper()
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal("cannot create test value")
	}
	return hex.EncodeToString(b[:])
}

func TestCallUnexposedMiddlewareIsAuditedWithoutCollaborators(t *testing.T) {
	s, fx := testService(t)
	secret := privateTestValue(t)
	if err := fx.vault.Upsert("leak", "secret", secret, "", ""); err != nil {
		t.Fatal(err)
	}
	text, isErr := s.Call(t.Context(), "client-"+secret, "db_query", map[string]any{"middleware": "missing"})
	if !isErr || text == "" {
		t.Fatalf("unknown middleware call = %q %v", text, isErr)
	}
	entries := fx.store.ListAudit("missing", 10)
	if len(entries) != 1 || entries[0].Allowed || entries[0].Tool != "db_query" || entries[0].Client == "client-"+secret {
		t.Fatalf("denial audit = %+v", entries)
	}
	if def, ok := IsTool("ws_sql_query"); !ok || def.Type != "websocket" {
		t.Fatal("SQL console tool missing from catalog")
	}
	if len(s.ToolList()) != 0 {
		t.Fatal("no exposed middleware must yield no tools")
	}
}

func TestEmptyMiddlewareAutoSelectsSingleCandidate(t *testing.T) {
	s, fx := testService(t)
	p := &store.Pack{Name: "p1", Enabled: true}
	m1 := &mwconfig.Middleware{Name: "only_mysql", Type: "mysql", Config: mwconfig.MWConfig{
		Host: "127.0.0.1", Port: 3306, User: "u", Database: "d",
		Perms: map[string]bool{"select": false},
	}}
	if err := fx.store.SaveMiddleware(m1); err != nil {
		t.Fatal(err)
	}
	p.MiddlewareIDs = []int64{m1.ID}
	if err := fx.store.SavePack(p); err != nil {
		t.Fatal(err)
	}
	// Empty middleware should auto-route to only_mysql (and hit its permission check, NOT "不存在").
	text, isErr := s.Call(t.Context(), "test", "db_query", map[string]any{"sql": "SELECT 1"})
	if !isErr || !strings.Contains(text, "only_mysql") || strings.Contains(text, "不存在") {
		t.Fatalf("expected auto-routing to only_mysql, got: %q", text)
	}

	// Adding a second mysql middleware must disable auto-selection and list both choices.
	m2 := &mwconfig.Middleware{Name: "second_mysql", Type: "mysql", Config: mwconfig.MWConfig{
		Host: "127.0.0.1", Port: 3306, User: "u", Database: "d",
		Perms: map[string]bool{"select": false},
	}}
	if err := fx.store.SaveMiddleware(m2); err != nil {
		t.Fatal(err)
	}
	p.MiddlewareIDs = []int64{m1.ID, m2.ID}
	if err := fx.store.SavePack(p); err != nil {
		t.Fatal(err)
	}
	text2, isErr2 := s.Call(t.Context(), "test", "db_query", map[string]any{"sql": "SELECT 1"})
	if !isErr2 || !strings.Contains(text2, "不存在") || !strings.Contains(text2, "only_mysql") || !strings.Contains(text2, "second_mysql") {
		t.Fatalf("expected disambiguation error listing both, got: %q", text2)
	}
}

func TestRedisToolSchemaAndSummaryWithDBs(t *testing.T) {
	s, fx := testService(t)
	r1 := &mwconfig.Middleware{Name: "cache_allow", Type: "redis", Config: mwconfig.MWConfig{
		Host: "127.0.0.1", Port: 6379, RedisMode: "standalone",
		RedisDBs: []mwconfig.RedisDB{{DB: 0, Description: "会话缓存"}, {DB: 2, Description: "订单防重锁"}},
		Perms:    map[string]bool{"read": true},
	}}
	r2 := &mwconfig.Middleware{Name: "cache_cluster", Type: "redis", Config: mwconfig.MWConfig{
		Addrs: "127.0.0.1:7000", RedisMode: "cluster",
		Perms: map[string]bool{"read": true},
	}}
	r3 := &mwconfig.Middleware{Name: "cache_any", Type: "redis", Config: mwconfig.MWConfig{
		Host: "127.0.0.1", Port: 6379, RedisMode: "standalone",
		Perms: map[string]bool{"read": true},
	}}
	for _, m := range []*mwconfig.Middleware{r1, r2, r3} {
		if err := fx.store.SaveMiddleware(m); err != nil {
			t.Fatal(err)
		}
	}
	if err := fx.store.SavePack(&store.Pack{Name: "redis_pack", Enabled: true, MiddlewareIDs: []int64{r1.ID, r2.ID, r3.ID}}); err != nil {
		t.Fatal(err)
	}
	tools := s.ToolList()
	found := map[string]map[string]any{}
	for _, entry := range tools {
		found[entry["name"].(string)] = entry
	}
	for _, name := range []string{"redis_command", "redis_scan"} {
		entry := found[name]
		if entry == nil {
			t.Fatalf("missing tool %s", name)
		}
		schema := entry["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		dbProp, ok := props["db"].(map[string]any)
		if !ok || dbProp["type"] != "integer" || dbProp["minimum"] != 0 || dbProp["maximum"] != 255 {
			t.Fatalf("%s db schema = %+v", name, dbProp)
		}
		for _, req := range schema["required"].([]string) {
			if req == "db" {
				t.Fatalf("%s db must be optional", name)
			}
		}
		desc := entry["description"].(string)
		if !strings.Contains(desc, "仅限 DB 库：DB 0：会话缓存、DB 2：订单防重锁") || !strings.Contains(desc, "Cluster 集群（仅支持 DB 0）") {
			t.Fatalf("%s description missing redis DB summary: %s", name, desc)
		}
	}
	if strings.Contains(s.Summary(r3), "仅限 DB 库") {
		t.Fatalf("empty redis_dbs summary should not list allowlist: %s", s.Summary(r3))
	}
}
