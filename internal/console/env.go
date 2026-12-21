package console

import (
	"action2mcp/internal/execution"
	"database/sql"
	"errors"
	"net/http"
	"strings"
)

type envToolSummary struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Title  string `json:"title,omitempty"`
	Method string `json:"method"`
	URL    string `json:"url"`
}

type envServiceView struct {
	*execution.EnvService
	BoundTools          []envToolSummary `json:"bound_tools"`
	MatchedUnboundTools []envToolSummary `json:"matched_unbound_tools"`
}

func summarizeEnvTool(t *execution.Tool) envToolSummary {
	return envToolSummary{
		ID:     t.ID,
		Name:   t.Name,
		Title:  t.Title,
		Method: t.Method,
		URL:    t.URL,
	}
}

func (a *Server) envServiceViews() ([]envServiceView, error) {
	svcs, err := a.store.ListEnvServices()
	if err != nil {
		return nil, err
	}
	tools, err := a.store.ListTools()
	if err != nil {
		return nil, err
	}
	bound := make(map[string][]envToolSummary, len(svcs))
	matched := make(map[int64][]envToolSummary, len(svcs))
	for _, t := range tools {
		if execution.IsFlowMethod(t.Method) {
			continue
		}
		if execution.IsGenericHTTPMethod(t.Method) && t.Config.GenericHTTP != nil {
			seen := map[string]bool{}
			for _, raw := range t.Config.GenericHTTP.AllowedServices {
				name := strings.TrimSpace(raw)
				if name == "" || seen[name] {
					continue
				}
				seen[name] = true
				bound[name] = append(bound[name], summarizeEnvTool(t))
			}
			continue
		}
		if name := strings.TrimSpace(t.Config.EnvService); name != "" {
			bound[name] = append(bound[name], summarizeEnvTool(t))
			continue
		}
		if sv, _ := execution.MatchEnvService(svcs, t.URL); sv != nil {
			matched[sv.ID] = append(matched[sv.ID], summarizeEnvTool(t))
		}
	}
	out := make([]envServiceView, 0, len(svcs))
	for _, sv := range svcs {
		bt := bound[sv.Name]
		if bt == nil {
			bt = []envToolSummary{}
		}
		mt := matched[sv.ID]
		if mt == nil {
			mt = []envToolSummary{}
		}
		out = append(out, envServiceView{
			EnvService:          sv,
			BoundTools:          bt,
			MatchedUnboundTools: mt,
		})
	}
	return out, nil
}

func (a *Server) registerEnvServices(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/env-services", func(w http.ResponseWriter, r *http.Request) {
		views, err := a.envServiceViews()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeList(w, r, views)
	})
	save := func(w http.ResponseWriter, r *http.Request, id int64) {
		var sv execution.EnvService
		if err := readJSON(r, &sv); err != nil {
			writeErr(w, 400, err)
			return
		}
		sv.ID = id
		if err := a.store.SaveEnvService(&sv); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, sv)
	}
	mux.HandleFunc("POST /api/env-services", func(w http.ResponseWriter, r *http.Request) { save(w, r, 0) })
	mux.HandleFunc("PUT /api/env-services/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := pathID(r)
		if id <= 0 {
			writeErr(w, 400, errors.New("服务环境 ID 无效"))
			return
		}
		save(w, r, id)
	})
	mux.HandleFunc("DELETE /api/env-services/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := a.store.DeleteEnvService(pathID(r)); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/env-services/{id}/bind-tools", func(w http.ResponseWriter, r *http.Request) {
		id := pathID(r)
		var in struct {
			ToolIDs []int64 `json:"tool_ids"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		n, err := a.store.BindToolsToEnvService(id, in.ToolIDs)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeErr(w, 404, errors.New("服务环境不存在"))
				return
			}
			writeErr(w, 400, err)
			return
		}
		if n > 0 {
			a.toolsChanged()
		}
		writeJSON(w, 200, map[string]any{"ok": true, "bound": n})
	})
}
