package console

import (
	"action2mcp/internal/credential"
	"action2mcp/internal/mwconfig"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var autoMWSecret = regexp.MustCompile(`^mw_[0-9a-f]{8}_password$`)

type mwView struct {
	*mwconfig.Middleware
	PasswordSet bool     `json:"password_set"`
	Packs       []string `json:"packs"`
	Summary     string   `json:"summary"`
	KindLabel   string   `json:"kind_label"`
}

type mwInput struct {
	mwconfig.Middleware
	Password      string `json:"password"`       // write-only
	ClearPassword bool   `json:"clear_password"` // remove the password
}

var mwTestSeq int64

func (a *Server) mwViews() []mwView {
	ms, _ := a.store.ListMiddleware()
	packs, _ := a.store.ListPacks()
	byMW := map[int64][]string{}
	for _, p := range packs {
		for _, id := range p.MiddlewareIDs {
			label := p.Name
			if !p.Enabled {
				label += "（未开启）"
			}
			byMW[id] = append(byMW[id], label)
		}
	}
	out := []mwView{}
	for _, m := range ms {
		v := mwView{Middleware: m, Packs: byMW[m.ID], Summary: a.middlewares().Summary(m), KindLabel: m.KindLabel()}
		if v.Packs == nil {
			v.Packs = []string{}
		}
		if m.Config.PasswordRef != "" {
			val, _ := a.vault.Lookup(m.Config.PasswordRef)
			v.PasswordSet = val != ""
		}
		out = append(out, v)
	}
	return out
}

func (a *Server) vaultIDByName(name string) int64 {
	for _, it := range a.vault.List() {
		if it.Name == name {
			return it.ID
		}
	}
	return 0
}

// prepareMW merges the input with the stored middleware (password ref is kept unless changed).
func (a *Server) prepareMW(in *mwInput, id int64) (*mwconfig.Middleware, error) {
	m := in.Middleware
	m.ID = id
	m.Name = strings.TrimSpace(m.Name)
	ref := strings.TrimSpace(m.Config.PasswordRef)
	if id != 0 {
		old, err := a.store.GetMiddleware(id)
		if err != nil {
			return nil, errors.New("中间件不存在")
		}
		if ref == "" && !in.ClearPassword {
			ref = old.Config.PasswordRef
		}
		m.CreatedAt = old.CreatedAt
	}
	if in.ClearPassword && in.Password == "" {
		ref = ""
	}
	if ref != "" {
		if !credential.ValidName(ref) {
			return nil, errors.New("密码配置项名称只能包含字母、数字和下划线")
		}
		if _, ok := a.vault.Lookup(ref); !ok && in.Password == "" {
			return nil, errors.New("配置管理里没有名为 " + ref + " 的配置项")
		}
	}
	m.Config.PasswordRef = ref
	return &m, nil
}

func (a *Server) registerMW(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/middleware", func(w http.ResponseWriter, r *http.Request) {
		writeListView(w, r, a.mwViews(), map[string]any{
			"perm_defs": mwconfig.MWPermDefs, "perm_defs_sql_console": mwconfig.MWSQLConsolePerms,
			"type_labels": mwconfig.MWTypeLabel, "mq_kinds": mwconfig.MQKindLabel,
		})
	})
	save := func(w http.ResponseWriter, r *http.Request, id int64) {
		var in mwInput
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		m, err := a.prepareMW(&in, id)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := m.Normalize(); err != nil {
			writeErr(w, 400, err)
			return
		}
		createdRef := ""
		if in.Password != "" {
			if m.Config.PasswordRef == "" {
				m.Config.PasswordRef = mwconfig.NewSecretName()
				createdRef = m.Config.PasswordRef
			}
			if err := a.vault.Upsert(m.Config.PasswordRef, "secret", in.Password, "", "中间件「"+m.Name+"」的密码"); err != nil {
				writeErr(w, 400, err)
				return
			}
		}
		if err := a.store.SaveMiddleware(m); err != nil {
			if createdRef != "" {
				a.vault.Delete(a.vaultIDByName(createdRef))
			}
			writeErr(w, 400, err)
			return
		}
		if m.Type == "websocket" && strings.TrimSpace(m.Config.URL) != "" {
			a.store.EnsureConfiguredSite(m.Config.URL)
		}
		a.dropDriver(m.ID)
		a.toolsChanged()
		for _, v := range a.mwViews() {
			if v.ID == m.ID {
				writeJSON(w, 200, v)
				return
			}
		}
		writeJSON(w, 200, map[string]any{"id": m.ID})
	}
	mux.HandleFunc("POST /api/middleware", func(w http.ResponseWriter, r *http.Request) { save(w, r, 0) })
	mux.HandleFunc("PUT /api/middleware/{id}", func(w http.ResponseWriter, r *http.Request) { save(w, r, pathID(r)) })
	mux.HandleFunc("DELETE /api/middleware/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := pathID(r)
		m, err := a.store.GetMiddleware(id)
		if err != nil {
			writeErr(w, 404, errors.New("中间件不存在"))
			return
		}
		a.dropDriver(id)
		if err := a.store.DeleteMiddleware(id); err != nil {
			writeErr(w, 400, err)
			return
		}
		// remove the auto-created password item when nothing else uses it
		if ref := m.Config.PasswordRef; autoMWSecret.MatchString(ref) && len(a.vaultUsage()[ref]) == 0 {
			a.vault.Delete(a.vaultIDByName(ref))
		}
		a.toolsChanged()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/middleware/test", func(w http.ResponseWriter, r *http.Request) {
		var in mwInput
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		m := in.Middleware
		if m.ID != 0 {
			old, err := a.store.GetMiddleware(m.ID)
			if err != nil {
				writeErr(w, 404, errors.New("中间件不存在"))
				return
			}
			if m.Type == "" { // test the saved config
				m = *old
			} else if strings.TrimSpace(m.Config.PasswordRef) == "" && !in.ClearPassword {
				m.Config.PasswordRef = old.Config.PasswordRef
			}
		}
		if m.Name == "" {
			m.Name = "未命名"
		}
		if err := m.Normalize(); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if in.Password != "" {
			m.OverridePassword(in.Password)
		} else if in.ClearPassword {
			m.OverridePassword("")
		}
		pw, _ := a.middlewares().Password(&m)
		m.ID = -atomic.AddInt64(&mwTestSeq, 1) // separate client cache, dropped right after
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		start := time.Now()
		msg, err := a.middlewares().Test(ctx, &m)
		a.dropDriver(m.ID)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": a.middlewares().ScrubError(err, pw), "ms": time.Since(start).Milliseconds()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "msg": msg, "ms": time.Since(start).Milliseconds()})
	})
	mux.HandleFunc("GET /api/middleware/audit", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		page, requested, valid := requestedPage(w, r)
		if !valid {
			return
		}
		mw := r.URL.Query().Get("mw")
		if requested {
			result, err := a.store.AuditPage(mw, page)
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, result)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		writeJSON(w, 200, a.store.ListAudit(mw, limit))
	})
	mux.Handle("POST /api/middleware/audit/{id}/result", a.approvalOnly(func(w http.ResponseWriter, r *http.Request) {
		var in struct{}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		id := pathID(r)
		full, truncated, err := a.store.AuditResult(id)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, errors.New("操作审计记录不存在"))
			return
		}
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"id": id, "result": full, "truncated": truncated})
	}))
	mux.HandleFunc("DELETE /api/middleware/audit", func(w http.ResponseWriter, r *http.Request) {
		a.store.DB().Exec(`DELETE FROM mw_audit`)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
}
