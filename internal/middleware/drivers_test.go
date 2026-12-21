package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type observation struct {
	allow                   bool
	required                []string
	action, blocked, result string
	err                     error
}

func (o *observation) Require(action string, perms ...string) (string, bool) {
	o.action = action
	o.required = append(o.required, perms...)
	if !o.allow {
		return "permission-denied", false
	}
	return "", true
}
func (o *observation) Block(action, message string) string {
	o.action, o.blocked = action, message
	return message
}
func (o *observation) Complete(action, result string, err error) (string, bool) {
	o.action, o.result, o.err = action, result, err
	return "observed-and-scrubbed", err != nil
}

func TestPermissionDenialNeverResolvesCredentials(t *testing.T) {
	for _, tc := range []struct {
		kind, tool, permission string
		args                   map[string]any
	}{
		{"mysql", "db_query", "select", map[string]any{"sql": "SELECT 1"}},
		{"mysql", "db_query", "update", map[string]any{"sql": "UPDATE shop.orders SET x=2 WHERE id=1"}},
		{"redis", "redis_command", "write", map[string]any{"command": "SET order:1 private-value"}},
		{"redis", "redis_scan", "read", map[string]any{"match": "order:*"}},
		{"mq", "mq_send", "send", map[string]any{"topic": "order"}},
		{"mq", "mq_peek", "consume", map[string]any{"topic": "order"}},
	} {
		t.Run(tc.kind+"/"+tc.tool+"/"+tc.permission, func(t *testing.T) {
			var d Drivers
			m := &Target{Name: "scoped", Type: tc.kind, Password: func() (string, error) { t.Fatal("credentials resolved after permission denial"); return "", nil }}
			o := &observation{}
			got, isError := d.Execute(context.Background(), m, tc.tool, tc.args, o)
			if got != "permission-denied" || !isError || !reflect.DeepEqual(o.required, []string{tc.permission}) || o.action == "" {
				t.Fatalf("reply=%q error=%t observation=%+v", got, isError, o)
			}
			if strings.Contains(o.action, "private-value") {
				t.Fatal("Redis audit action contains a value")
			}
		})
	}
}

func TestScopeViolationsNeverResolveCredentials(t *testing.T) {
	for _, tc := range []struct {
		kind, tool string
		config     Config
		args       map[string]any
	}{
		{"mysql", "db_query", Config{AllowedDBs: []string{"shop"}}, map[string]any{"sql": "SELECT * FROM other.orders"}},
		{"mysql", "db_query", Config{}, map[string]any{"sql": "SELECT SLEEP(10)"}},
		{"redis", "redis_command", Config{KeyPrefixes: []string{"order:"}}, map[string]any{"command": "GET user:1"}},
		{"redis", "redis_scan", Config{KeyPrefixes: []string{"order:"}}, map[string]any{"match": "*"}},
		{"mq", "mq_send", Config{Topics: []string{"order*"}}, map[string]any{"topic": "user"}},
	} {
		t.Run(tc.kind+"/"+tc.tool, func(t *testing.T) {
			var d Drivers
			m := &Target{Name: "scoped", Type: tc.kind, Config: tc.config, Password: func() (string, error) { t.Fatal("credentials resolved before scope rejection"); return "", nil }}
			o := &observation{allow: true}
			_, isError := d.Execute(context.Background(), m, tc.tool, tc.args, o)
			if !isError || o.blocked == "" || o.action == "" {
				t.Fatalf("error=%t observation=%+v", isError, o)
			}
		})
	}
}

func TestCredentialResolutionFailureUsesCompletionPort(t *testing.T) {
	sentinel := errors.New("credential-unavailable")
	for _, kind := range []string{"mysql", "redis", "mq"} {
		t.Run(kind, func(t *testing.T) {
			var d Drivers
			m := &Target{Name: "db", Type: kind, Config: Config{MQKind: "kafka"}, Password: func() (string, error) { return "", sentinel }}
			tool := map[string]string{"mysql": "db_query", "redis": "redis_command", "mq": "mq_send"}[kind]
			args := map[string]any{"sql": "SELECT 1", "command": "GET order:1", "topic": "order"}
			o := &observation{allow: true}
			reply, isError := d.Execute(context.Background(), m, tool, args, o)
			if reply != "observed-and-scrubbed" || !isError || !errors.Is(o.err, sentinel) {
				t.Fatalf("reply=%q error=%t observation=%+v", reply, isError, o)
			}
		})
	}
}

type fakeRedis struct {
	redis.UniversalClient
	mu       sync.Mutex
	args     []any
	value    any
	scanKeys []string
	version  string
	pingErr  error
	closed   chan struct{}
	once     sync.Once
}

func (r *fakeRedis) Do(ctx context.Context, args ...any) *redis.Cmd {
	r.mu.Lock()
	r.args = append([]any(nil), args...)
	val := r.value
	r.mu.Unlock()
	cmd := redis.NewCmd(ctx, args...)
	cmd.SetVal(val)
	return cmd
}

func (r *fakeRedis) Scan(ctx context.Context, cursor uint64, match string, count int64) *redis.ScanCmd {
	r.mu.Lock()
	keys := append([]string(nil), r.scanKeys...)
	r.args = []any{"SCAN", cursor, "MATCH", match, "COUNT", count}
	r.mu.Unlock()
	cmd := redis.NewScanCmd(ctx, nil, cursor, match, count)
	cmd.SetVal(keys, 0)
	return cmd
}

func (r *fakeRedis) Ping(ctx context.Context) *redis.StatusCmd {
	cmd := redis.NewStatusCmd(ctx)
	if r.pingErr != nil {
		cmd.SetErr(r.pingErr)
		return cmd
	}
	cmd.SetVal("PONG")
	return cmd
}

func (r *fakeRedis) Info(ctx context.Context, section ...string) *redis.StringCmd {
	cmd := redis.NewStringCmd(ctx)
	ver := r.version
	if ver == "" {
		ver = "7.2.0"
	}
	cmd.SetVal("redis_version:" + ver + "\r\n")
	return cmd
}

func (r *fakeRedis) Close() error {
	if r.closed != nil {
		r.once.Do(func() { close(r.closed) })
	}
	return nil
}

func TestCachedRedisUsesObserverAndResultBudget(t *testing.T) {
	var d Drivers
	m := &Target{ID: 1, Type: "redis", Name: "cache", CacheConfig: `{"host":"fake"}`, Config: Config{MaxResultKB: 1}, Password: func() (string, error) { return "pw", nil }}
	cl := &fakeRedis{value: strings.Repeat("界", 1000)}
	// Populate only the package-owned cache; no real Redis/network is used.
	d.putScoped(m.ID, m.cacheKey("pw"), m.redisCacheKey("pw", 0), cl)
	o := &observation{allow: true}
	reply, isError := d.Execute(context.Background(), m, "redis_command", map[string]any{"command": "GET order:1"}, o)
	if reply != "observed-and-scrubbed" || isError || !strings.Contains(o.result, `"truncated":true`) || !reflect.DeepEqual(cl.args, []any{"GET", "order:1"}) {
		t.Fatalf("reply=%q error=%t args=%v result=%s", reply, isError, cl.args, o.result)
	}
	if o.action != "GET order:1" {
		t.Fatalf("action=%q", o.action)
	}
}

func TestParseRedisDB(t *testing.T) {
	valid := []struct {
		name string
		args map[string]any
		def  int
		want int
	}{
		{"missing", map[string]any{}, 0, 0},
		{"missing_default", map[string]any{}, 3, 3},
		{"nil", map[string]any{"db": nil}, 2, 2},
		{"empty_str", map[string]any{"db": "  "}, 4, 4},
		{"int_zero", map[string]any{"db": 0}, 5, 0},
		{"int_255", map[string]any{"db": 255}, 0, 255},
		{"int32", map[string]any{"db": int32(2)}, 0, 2},
		{"int64", map[string]any{"db": int64(7)}, 0, 7},
		{"float_whole", map[string]any{"db": float64(12)}, 0, 12},
		{"json_number", map[string]any{"db": json.Number("9")}, 0, 9},
		{"json_number_empty", map[string]any{"db": json.Number("")}, 3, 3},
		{"string", map[string]any{"db": " 15 "}, 0, 15},
	}
	for _, tc := range valid {
		t.Run("ok/"+tc.name, func(t *testing.T) {
			got, err := parseRedisDB(tc.args, tc.def)
			if err != nil || got != tc.want {
				t.Fatalf("parseRedisDB(%v, %d) = %d, %v; want %d", tc.args, tc.def, got, err, tc.want)
			}
		})
	}
	invalid := []struct {
		name string
		val  any
	}{
		{"negative_int", -1},
		{"over_255_int", 256},
		{"negative_int64", int64(-2)},
		{"over_255_int64", int64(1 << 40)},
		{"float_frac", 1.5},
		{"float_nan", math.NaN()},
		{"float_inf", math.Inf(1)},
		{"float_over", float64(300)},
		{"string_frac", "1.5"},
		{"string_alpha", "2abc"},
		{"string_neg", "-1"},
		{"json_number_frac", json.Number("2.5")},
		{"bool", true},
		{"slice", []any{1}},
	}
	for _, tc := range invalid {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			if got, err := parseRedisDB(map[string]any{"db": tc.val}, 0); err == nil {
				t.Fatalf("parseRedisDB(%v) succeeded with %d, want error", tc.val, got)
			}
		})
	}
}

func TestRedisMultiDBPoolCoexistenceConcurrencyAndDrop(t *testing.T) {
	var d Drivers
	m := &Target{ID: 7, Type: "redis", Name: "cache", CacheConfig: `{"host":"fake","v":1}`, Password: func() (string, error) { return "pw", nil }}
	c0 := &fakeRedis{value: "v0", closed: make(chan struct{})}
	c2 := &fakeRedis{value: "v2", closed: make(chan struct{})}
	dup := &fakeRedis{value: "dup", closed: make(chan struct{})}
	cfgKey := m.cacheKey("pw")
	d.putScoped(m.ID, cfgKey, m.redisCacheKey("pw", 0), c0)
	d.putScoped(m.ID, cfgKey, m.redisCacheKey("pw", 2), c2)
	// Concurrent duplicate init for the same key must keep existing and close extra client.
	got := d.putScoped(m.ID, cfgKey, m.redisCacheKey("pw", 2), dup)
	if got != c2 {
		t.Fatal("putScoped replaced existing client for same key")
	}
	select {
	case <-dup.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("duplicate concurrent client was not closed")
	}
	// Both DB 0 and DB 2 remain usable and isolated.
	o0 := &observation{allow: true}
	if reply, isErr := d.Execute(context.Background(), m, "redis_command", map[string]any{"command": "GET k0"}, o0); isErr || reply != "observed-and-scrubbed" || !strings.Contains(o0.result, `"v0"`) || o0.action != "GET k0" {
		t.Fatalf("db0 reply=%q err=%t obs=%+v", reply, isErr, o0)
	}
	o2 := &observation{allow: true}
	if reply, isErr := d.Execute(context.Background(), m, "redis_command", map[string]any{"command": "GET k2", "db": 2}, o2); isErr || reply != "observed-and-scrubbed" || !strings.Contains(o2.result, `"v2"`) || o2.action != "[db=2] GET k2" {
		t.Fatalf("db2 reply=%q err=%t obs=%+v", reply, isErr, o2)
	}
	// Config change must close all old DB pools for this middleware.
	replacement := &closingClient{make(chan struct{})}
	d.putScoped(m.ID, cfgKey+"|rotated", cfgKey+"|rotated|db=0", replacement)
	for _, cl := range []*fakeRedis{c0, c2} {
		select {
		case <-cl.closed:
		case <-time.After(2 * time.Second):
			t.Fatal("old DB pool was not closed after config rotation")
		}
	}
	// Drop closes all entries and clears registries.
	d.Drop(m.ID)
	awaitClosed(t, replacement)
	if len(d.keys) != 0 || len(d.cfgs) != 0 {
		t.Fatalf("driver registries not empty after Drop: keys=%v cfgs=%v", d.keys, d.cfgs)
	}
}

func TestRedisDBAllowlistAndClusterGuardNeverResolveCredentials(t *testing.T) {
	noCred := func() (string, error) { t.Fatal("credentials resolved on rejected DB"); return "", nil }
	cases := []struct {
		name string
		cfg  Config
		tool string
		args map[string]any
		want string
	}{
		{"invalid_db_cmd", Config{}, "redis_command", map[string]any{"command": "GET a", "db": "1.5"}, "0-255"},
		{"invalid_db_scan", Config{}, "redis_scan", map[string]any{"match": "a*", "db": -1}, "0-255"},
		{"cluster_nonzero_cmd", Config{RedisMode: "cluster"}, "redis_command", map[string]any{"command": "GET a", "db": 1}, "Cluster"},
		{"cluster_nonzero_scan", Config{RedisMode: "cluster"}, "redis_scan", map[string]any{"match": "a*", "db": 2}, "Cluster"},
		{"allowlist_default_0_denied", Config{RedisDBs: []RedisDB{{DB: 2, Description: "订单"}}}, "redis_command", map[string]any{"command": "GET a"}, "DB 2（订单）"},
		{"allowlist_explicit_denied_cmd", Config{RedisDBs: []RedisDB{{DB: 2}, {DB: 5, Description: "锁"}}}, "redis_command", map[string]any{"command": "GET a", "db": 3}, "DB 2、DB 5（锁）"},
		{"allowlist_explicit_denied_scan", Config{RedisDBs: []RedisDB{{DB: 2}}}, "redis_scan", map[string]any{"match": "a*", "db": 0}, "DB 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var d Drivers
			m := &Target{Name: "cache", Type: "redis", Config: tc.cfg, Password: noCred}
			o := &observation{allow: true}
			got, isErr := d.Execute(context.Background(), m, tc.tool, tc.args, o)
			if !isErr || !strings.Contains(got, tc.want) || o.blocked == "" || o.action == "" {
				t.Fatalf("got=%q isErr=%t obs=%+v, want containing %q", got, isErr, o, tc.want)
			}
		})
	}
	// Allowed DB routes redis_scan to that DB pool and records [db=N] in audit action.
	var d Drivers
	m := &Target{ID: 9, Name: "cache", Type: "redis", CacheConfig: `{"host":"fake"}`,
		Config:   Config{RedisDBs: []RedisDB{{DB: 2, Description: "订单"}}},
		Password: func() (string, error) { return "pw", nil }}
	c2 := &fakeRedis{scanKeys: []string{"order:1", "order:2"}, closed: make(chan struct{})}
	d.putScoped(m.ID, m.cacheKey("pw"), m.redisCacheKey("pw", 2), c2)
	o := &observation{allow: true}
	reply, isErr := d.Execute(context.Background(), m, "redis_scan", map[string]any{"match": "order:*", "db": 2}, o)
	if isErr || reply != "observed-and-scrubbed" || !strings.Contains(o.result, `"order:1"`) || o.action != "[db=2] SCAN MATCH order:*" {
		t.Fatalf("scan reply=%q err=%t obs=%+v", reply, isErr, o)
	}
	d.Drop(m.ID)
	<-c2.closed
}

func TestRedisTestTargetSelectsDefaultOrFirstAllowedDB(t *testing.T) {
	if got := (&Config{}).testRedisDB(); got != 0 {
		t.Fatalf("empty config testRedisDB=%d", got)
	}
	if got := (&Config{RedisDBs: []RedisDB{{DB: 2}, {DB: 0}}}).testRedisDB(); got != 0 {
		t.Fatalf("allowlist with 0 testRedisDB=%d", got)
	}
	if got := (&Config{RedisDBs: []RedisDB{{DB: 5}, {DB: 2}}}).testRedisDB(); got != 5 {
		t.Fatalf("allowlist without 0 testRedisDB=%d", got)
	}
	if got := (&Config{RedisMode: "cluster", RedisDBs: []RedisDB{{DB: 5}}}).testRedisDB(); got != 0 {
		t.Fatalf("cluster testRedisDB=%d", got)
	}
	var d Drivers
	m := &Target{ID: 11, Name: "cache", Type: "redis", CacheConfig: `{"host":"fake"}`,
		Config:   Config{RedisDBs: []RedisDB{{DB: 5, Description: "会话"}}},
		Password: func() (string, error) { return "pw", nil }}
	c5 := &fakeRedis{version: "7.4.0", closed: make(chan struct{})}
	d.putScoped(m.ID, m.cacheKey("pw"), m.redisCacheKey("pw", 5), c5)
	msg, err := d.Test(context.Background(), m)
	if err != nil || !strings.Contains(msg, "DB 5") || !strings.Contains(msg, "7.4.0") {
		t.Fatalf("Test msg=%q err=%v", msg, err)
	}
	d.Drop(m.ID)
	<-c5.closed
}

type closingClient struct{ done chan struct{} }

func (c *closingClient) Close() error { close(c.done); return nil }
func awaitClosed(t *testing.T, c *closingClient) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		t.Fatal("old native client was not closed")
	}
}

func TestPoolReplacementAndDropOwnLifecycle(t *testing.T) {
	var d Drivers
	old, current := &closingClient{make(chan struct{})}, &closingClient{make(chan struct{})}
	d.put(1, "old", old)
	d.put(1, "new", current)
	awaitClosed(t, old)
	if _, ok := d.pool.Load("old"); ok {
		t.Fatal("stale cache entry survived configuration change")
	}
	if v, ok := d.pool.Load("new"); !ok || v != current {
		t.Fatal("replacement cache entry missing")
	}
	d.Drop(1)
	awaitClosed(t, current)
	if _, ok := d.pool.Load("new"); ok {
		t.Fatal("dropped entry survived")
	}
	d.Drop(1) // idempotent; must not double-close the same client
}

func TestConcurrentPoolInvalidation(t *testing.T) {
	var d Drivers
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				key := fmt.Sprint(id, "/", j)
				d.put(id, key, struct{}{})
				d.pool.Load(key)
				d.Drop(id)
			}
		}(int64(i))
	}
	wg.Wait()
	if len(d.keys) != 0 {
		t.Fatal("invalidated key registry not empty")
	}
}

func TestConnectionCacheIdentityRetainsCanonicalConfigAndPassword(t *testing.T) {
	m := &Target{ID: 42, Type: "mysql", CacheConfig: `{"host":"localhost","ws_headers":{"Authorization":"{{secret.auth}}"}}`}
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s", m.ID, m.Type, m.CacheConfig, "pw")))
	if got := m.cacheKey("pw"); got != hex.EncodeToString(h[:]) {
		t.Fatalf("cache identity changed: %s", got)
	}
	if m.cacheKey("pw") == m.cacheKey("rotated") {
		t.Fatal("credential rotation reused cache key")
	}
	old := m.cacheKey("pw")
	m.CacheConfig += " "
	if old == m.cacheKey("pw") {
		t.Fatal("full configuration no longer participates in cache key")
	}
}
