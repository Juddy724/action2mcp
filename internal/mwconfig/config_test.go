package mwconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedisDBsNormalizeAndJSONSerialization(t *testing.T) {
	m := &Middleware{
		Name: "cache",
		Type: "redis",
		Config: MWConfig{
			Host:      "127.0.0.1",
			RedisMode: "standalone",
			RedisDBs: []RedisDB{
				{DB: 0, Description: "  用户会话缓存  "},
				{DB: 2, Description: ""},
				{DB: 15, Description: "订单防重锁"},
			},
		},
	}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if got := m.Config.RedisDBs[0].Description; got != "用户会话缓存" {
		t.Fatalf("description not trimmed: %q", got)
	}
	if got := m.RedisDBListForAI(); got != "DB 0：用户会话缓存、DB 2、DB 15：订单防重锁" {
		t.Fatalf("RedisDBListForAI = %q", got)
	}
	raw, err := json.Marshal(m.Config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"db":0`) {
		t.Fatalf("db 0 omitted from JSON: %s", raw)
	}
	var decoded MWConfig
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.RedisDBs) != 3 || decoded.RedisDBs[0].DB != 0 || decoded.RedisDBs[1].DB != 2 || decoded.RedisDBs[2].DB != 15 {
		t.Fatalf("decoded redis_dbs = %+v", decoded.RedisDBs)
	}
}

func TestRedisDBsValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		mw   Middleware
		want string
	}{
		{
			name: "negative",
			mw: Middleware{Name: "c", Type: "redis", Config: MWConfig{
				Host: "127.0.0.1", RedisDBs: []RedisDB{{DB: -1}},
			}},
			want: "0-255",
		},
		{
			name: "above_255",
			mw: Middleware{Name: "c", Type: "redis", Config: MWConfig{
				Host: "127.0.0.1", RedisDBs: []RedisDB{{DB: 256}},
			}},
			want: "0-255",
		},
		{
			name: "duplicate",
			mw: Middleware{Name: "c", Type: "redis", Config: MWConfig{
				Host: "127.0.0.1", RedisDBs: []RedisDB{{DB: 2, Description: "a"}, {DB: 2, Description: "b"}},
			}},
			want: "重复",
		},
		{
			name: "cluster_nonzero",
			mw: Middleware{Name: "c", Type: "redis", Config: MWConfig{
				Addrs: "127.0.0.1:7000", RedisMode: "cluster", RedisDBs: []RedisDB{{DB: 1}},
			}},
			want: "Cluster",
		},
		{
			name: "legacy_database_invalid_suffix",
			mw: Middleware{Name: "c", Type: "redis", Config: MWConfig{
				Host: "127.0.0.1", Database: "2abc",
			}},
			want: "0-255",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.mw.Normalize()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Normalize() err=%v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestRedisDBsClusterZeroAndNonRedisCleared(t *testing.T) {
	cluster := &Middleware{
		Name: "cluster_cache",
		Type: "redis",
		Config: MWConfig{
			Addrs:     "127.0.0.1:7000",
			RedisMode: "cluster",
			RedisDBs:  []RedisDB{{DB: 0, Description: "默认分片"}},
		},
	}
	if err := cluster.Normalize(); err != nil {
		t.Fatalf("cluster DB 0 rejected: %v", err)
	}
	if got := cluster.RedisDBListForAI(); got != "DB 0：默认分片" {
		t.Fatalf("cluster RedisDBListForAI = %q", got)
	}

	mysqlMW := &Middleware{
		Name: "db",
		Type: "mysql",
		Config: MWConfig{
			Host:     "127.0.0.1",
			RedisDBs: []RedisDB{{DB: 2, Description: "ignored"}},
		},
	}
	if err := mysqlMW.Normalize(); err != nil {
		t.Fatalf("mysql Normalize failed: %v", err)
	}
	if mysqlMW.Config.RedisDBs != nil {
		t.Fatalf("non-redis kept RedisDBs: %+v", mysqlMW.Config.RedisDBs)
	}
	if got := (*Middleware)(nil).RedisDBListForAI(); got != "" {
		t.Fatalf("nil RedisDBListForAI = %q", got)
	}
}
