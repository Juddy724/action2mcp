package console

import (
	"action2mcp/internal/analysis"
	"action2mcp/internal/credential"
	"action2mcp/internal/execution"
	"action2mcp/internal/flow"
	"action2mcp/internal/mcp"
	"action2mcp/internal/recording"
	"action2mcp/internal/store"
	"action2mcp/internal/updater"
	"action2mcp/web"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("请求格式错误: %v", err)
	}
	return nil
}

// localOnly blocks cross-site requests from web pages (DNS rebinding / CSRF protection).
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		if host != "localhost" && host != "127.0.0.1" && host != "[::1]" && host != "::1" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "null" {
			u, err := url.Parse(o)
			if err != nil || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func randID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	staticFS := http.FileServer(http.FS(web.FS))
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		staticFS.ServeHTTP(w, r)
	}))

	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.status()) })

	mux.HandleFunc("POST /api/update/check", func(w http.ResponseWriter, r *http.Request) {
		if a.updater == nil || a.updater() == nil {
			writeErr(w, 501, errors.New("版本检测服务未启用"))
			return
		}
		info, err := a.updater().CheckNow()
		if err != nil {
			writeErr(w, 502, err)
			return
		}
		writeJSON(w, 200, info)
	})

	mux.HandleFunc("POST /api/update", func(w http.ResponseWriter, r *http.Request) {
		if a.updater == nil || a.updater() == nil {
			writeErr(w, 501, errors.New("版本更新服务未启用"))
			return
		}
		if recs, err := a.store.ListRecordings(); err == nil {
			for _, rec := range recs {
				if rec.Status == "recording" {
					writeErr(w, 409, errors.New("当前正在录制中，请先结束录制后再更新版本"))
					return
				}
			}
		}
		info, exePath, err := a.updater().ApplyUpdate()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":             true,
			"restarting":     true,
			"target_version": info.LatestVersion,
			"asset_name":     info.AssetName,
		})
		go func() {
			time.Sleep(200 * time.Millisecond)
			if a.shutdown != nil {
				a.shutdown()
			}
			if a.restart != nil {
				_ = a.restart(exePath)
			}
			if a.exit != nil {
				a.exit()
			}
		}()
	})

	mux.HandleFunc("POST /api/recordings/start", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name, URL string }
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		id, err := a.browser().StartRecording(in.Name, in.URL)
		if err != nil {
			writeErr(w, 409, err)
			return
		}
		writeJSON(w, 200, map[string]any{"id": id})
	})
	mux.HandleFunc("POST /api/recordings/stop", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Reason string }
		readJSON(r, &in)
		if in.Reason == "" {
			in.Reason = "console"
		}
		info, err := a.browser().StopRecording(in.Reason)
		if err != nil {
			writeJSON(w, 409, map[string]any{"error": err.Error(), "last": info})
			return
		}
		writeJSON(w, 200, info)
	})
	mux.HandleFunc("GET /api/recordings", func(w http.ResponseWriter, r *http.Request) {
		page, requested, valid := requestedPage(w, r)
		if !valid {
			return
		}
		if requested {
			view, err := a.store.RecordingsPage(page)
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, view)
			return
		}
		l, err := a.store.ListRecordings()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, l)
	})
	mux.HandleFunc("GET /api/recordings/{id}", func(w http.ResponseWriter, r *http.Request) {
		page, requested, valid := requestedPage(w, r)
		if !valid {
			return
		}
		rec, err := a.store.GetRecording(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("录制不存在"))
			return
		}
		reqs, err := a.store.ListRequests(rec.ID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		notes, err := a.store.RequestNotes(rec.ID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}

		view := map[string]any{"recording": rec}
		if requested {
			group := r.URL.Query().Get("group")
			if group != "" && group != "business" && group != "noise" {
				writeErr(w, 400, errors.New("group 只能是 business 或 noise"))
				return
			}
			result, reasons := a.requestListPage(reqs, notes, group == "noise", page)
			view["page"], view["page_size"], view["total"] = result.Page, result.PageSize, result.Total
			view["noise_reasons"] = reasons
			reqs = result.Items
		} else {
			for i := range reqs {
				a.markRecordingLogin(&reqs[i])
				recording.ApplyNote(&reqs[i], notes)
			}
		}
		for i := range reqs {
			reqs[i].URL = a.vault.Scrub(analysis.MaskURL(reqs[i].URL))
		}
		view["requests"] = reqs
		writeJSON(w, 200, view)
	})
	mux.HandleFunc("DELETE /api/recordings/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.store.DeleteRecording(pathID(r))
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		q, err := a.store.GetRequest(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("请求不存在"))
			return
		}
		cands := a.analysis().AnnotateCandidates(q, execution.SuggestParams(q))
		notes, err := a.store.RequestNotes(q.RecordingID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		q = a.analysis().ScrubRequest(q)
		recording.ApplyNote(q, notes)
		writeJSON(w, 200, map[string]any{"request": q, "candidates": cands})
	})
	mux.HandleFunc("PUT /api/requests/{id}/note", func(w http.ResponseWriter, r *http.Request) {
		q, err := a.store.GetRequest(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("请求不存在"))
			return
		}
		var n recording.Note
		if err := readJSON(r, &n); err != nil {
			writeErr(w, 400, err)
			return
		}
		// Identity and authorship always come from this console operation.
		n.RequestID, n.RecordingID, n.Source = q.ID, q.RecordingID, "user"
		if err := a.store.SetRequestNote(n); err != nil {
			switch {
			case errors.Is(err, sql.ErrNoRows):
				writeErr(w, 404, errors.New("请求不存在"))
			case errors.Is(err, recording.ErrInvalidNote):
				writeErr(w, 400, err)
			default:
				writeErr(w, 500, err)
			}
			return
		}
		notes, err := a.store.RequestNotes(q.RecordingID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, notes[q.ID])
	})
	mux.HandleFunc("DELETE /api/requests/{id}/note", func(w http.ResponseWriter, r *http.Request) {
		if _, err := a.store.GetRequest(pathID(r)); err != nil {
			writeErr(w, 404, errors.New("请求不存在"))
			return
		}
		if err := a.store.DeleteRequestNote(pathID(r)); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/requests/{id}/draft", func(w http.ResponseWriter, r *http.Request) {
		q, err := a.store.GetRequest(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("请求不存在"))
			return
		}
		var in struct {
			Params []execution.Candidate `json:"params"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		t, err := a.buildRequestDraft(q, in.Params)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, t)
	})

	// tools
	mux.HandleFunc("GET /api/tools", func(w http.ResponseWriter, r *http.Request) {
		page, requested, valid := requestedPage(w, r)
		if !valid {
			return
		}
		l, err := a.store.ListTools()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		if requested {
			packs, err := a.store.ListPacks()
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, pageTools(l, packs, page, r.URL.Query()))
			return
		}
		writeJSON(w, 200, l)
	})
	mux.HandleFunc("GET /api/tools/{id}", func(w http.ResponseWriter, r *http.Request) {
		t, err := a.store.GetTool(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("工具不存在"))
			return
		}
		resp := map[string]any{"tool": t, "input_schema": a.engine().McpInputSchema(t)}
		if envSvc := strings.TrimSpace(t.Config.EnvService); envSvc != "" {
			if sv, err := a.store.GetEnvServiceByName(envSvc); err == nil && sv != nil {
				resp["env_service"] = sv
			}
		}
		if execution.IsGenericHTTPMethod(t.Method) && t.Config.GenericHTTP != nil {
			list := make([]*execution.EnvService, 0, len(t.Config.GenericHTTP.AllowedServices))
			for _, name := range t.Config.GenericHTTP.AllowedServices {
				if sv, err := a.store.GetEnvServiceByName(name); err == nil && sv != nil {
					list = append(list, sv)
				}
			}
			resp["env_services"] = list
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("GET /api/tools/{id}/sample-output", func(w http.ResponseWriter, r *http.Request) {
		t, err := a.store.GetTool(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("工具不存在"))
			return
		}
		sample, source := a.sampleOutputForTool(t)
		writeJSON(w, 200, map[string]any{
			"ok":         true,
			"has_sample": sample != nil,
			"source":     source,
			"sample":     sample,
		})
	})
	saveTool := func(w http.ResponseWriter, r *http.Request, id int64) {
		var in struct {
			execution.Tool
			Approval json.RawMessage `json:"approval"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		t := in.Tool
		if in.Approval != nil {
			if err := json.Unmarshal(in.Approval, &t.Approval); err != nil || t.Approval == "" {
				writeErr(w, 400, errors.New("审批模式只能是 off 或 always"))
				return
			}
		}
		t.ID = id
		if err := a.tools().Persist(&t); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, t)
	}
	mux.HandleFunc("POST /api/tools", func(w http.ResponseWriter, r *http.Request) { saveTool(w, r, 0) })
	mux.HandleFunc("PUT /api/tools/{id}", func(w http.ResponseWriter, r *http.Request) { saveTool(w, r, pathID(r)) })
	mux.HandleFunc("DELETE /api/tools/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.store.DeleteTool(pathID(r))
		a.toolsChanged()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/tools/{id}/convert-to-middleware", func(w http.ResponseWriter, r *http.Request) {
		id := pathID(r)
		m, err := a.store.ConvertToolToSQLMiddleware(id)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, m)
	})
	mux.HandleFunc("GET /api/runtimes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"runtimes": flow.DetectRuntimes()})
	})
	mux.HandleFunc("POST /api/tools/flow/test", func(w http.ResponseWriter, r *http.Request) {
		if a.flow == nil || a.flow() == nil {
			writeErr(w, 500, errors.New("自定义工具编排执行器未就绪"))
			return
		}
		var in struct {
			Tool execution.Tool `json:"tool"`
			Args map[string]any `json:"args"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		if !execution.IsFlowMethod(in.Tool.Method) {
			in.Tool.Method = "FLOW"
		}
		if strings.TrimSpace(in.Tool.Name) == "" {
			in.Tool.Name = "test_flow_tool"
		}
		if err := in.Tool.Normalize(); err != nil {
			writeErr(w, 400, err)
			return
		}
		args := fillFlowDefaultArgs(&in.Tool, in.Args)
		res, err := a.flow().Run(r.Context(), &in.Tool, args, "控制台自定义工具测试")
		if res == nil && err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("POST /api/tools/{id}/run", func(w http.ResponseWriter, r *http.Request) {
		t, err := a.store.GetTool(pathID(r))
		if err != nil {
			writeErr(w, 404, errors.New("工具不存在"))
			return
		}
		var in struct {
			Args map[string]any `json:"args"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		if execution.IsFlowMethod(t.Method) {
			if a.flow == nil || a.flow() == nil {
				writeErr(w, 500, errors.New("自定义工具编排执行器未就绪"))
				return
			}
			args := fillFlowDefaultArgs(t, in.Args)
			res, err := a.flow().Run(r.Context(), t, args, "控制台工具运行")
			if res == nil && err != nil {
				writeErr(w, 400, err)
				return
			}
			writeJSON(w, 200, res)
			return
		}
		if execution.IsGenericHTTPMethod(t.Method) {
			eng := a.engine()
			prepared, perr := eng.Prepare(t, in.Args)
			if perr != nil {
				svc, env, method, uri := execution.GenericHTTPBlockedSummary(t, in.Args)
				a.auditGenericHTTP(eng, t, "控制台测试", svc, env, t.Name, method+" "+uri, method, false, "拦截："+perr.Error(), perr.Error(), 0)
				writeErr(w, 400, perr)
				return
			}
			res, rerr := eng.Send(prepared)
			svc, env, method, uri, _ := prepared.GenericHTTPInfo()
			action := strings.TrimSpace(method + " " + uri)
			if rerr != nil {
				a.auditGenericHTTP(eng, t, "控制台测试", svc, env, t.Name, action, method, true, "调用失败："+rerr.Error(), rerr.Error(), 0)
				writeErr(w, 400, rerr)
				return
			}
			summary := fmt.Sprintf("HTTP %d", res.Status)
			if res.Error != "" {
				summary = "请求失败：" + res.Error
			}
			if res.TraceID != "" {
				summary += " (traceId=" + res.TraceID + ")"
			}
			a.auditGenericHTTP(eng, t, "控制台测试", svc, env, t.Name, action, method, true, summary, res.Body, res.DurationMs)
			writeJSON(w, 200, res)
			return
		}
		res, err := a.engine().Execute(t, in.Args)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, res)
	})

	// packs
	mux.HandleFunc("GET /api/packs", func(w http.ResponseWriter, r *http.Request) {
		l, err := a.store.ListPacks()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeList(w, r, l)
	})
	savePack := func(w http.ResponseWriter, r *http.Request, id int64) {
		var p store.Pack
		if err := readJSON(r, &p); err != nil {
			writeErr(w, 400, err)
			return
		}
		p.ID = id
		p.Name = strings.TrimSpace(p.Name)
		p.Scenarios = strings.TrimSpace(p.Scenarios)
		p.Guide = strings.TrimSpace(p.Guide)
		if err := a.store.SavePack(&p); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, p)
	}
	mux.HandleFunc("POST /api/packs", func(w http.ResponseWriter, r *http.Request) { savePack(w, r, 0) })
	mux.HandleFunc("PUT /api/packs/{id}", func(w http.ResponseWriter, r *http.Request) { savePack(w, r, pathID(r)) })
	mux.HandleFunc("POST /api/packs/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		readJSON(r, &in)
		if err := a.store.SetPackEnabled(pathID(r), in.Enabled); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, a.status())
	})
	// membership: POST /api/packs/{id}/tools {"ids":[..]} adds, DELETE /api/packs/{id}/tools/{mid} removes
	// (same for /middleware). Other members are left untouched.
	for _, kind := range []string{"tools", "middleware"} {
		kind := kind
		mux.HandleFunc("POST /api/packs/{id}/"+kind, func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				IDs []int64 `json:"ids"`
			}
			if err := readJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			n, err := a.store.AddPackMembers(pathID(r), kind, in.IDs)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			if n > 0 {
				a.toolsChanged()
			}
			writeJSON(w, 200, map[string]any{"ok": true, "added": n})
		})
		mux.HandleFunc("DELETE /api/packs/{id}/"+kind+"/{mid}", func(w http.ResponseWriter, r *http.Request) {
			mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
			ok, err := a.store.RemovePackMember(pathID(r), kind, mid)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			if ok {
				a.toolsChanged()
			}
			writeJSON(w, 200, map[string]any{"ok": true, "removed": ok})
		})
	}
	mux.HandleFunc("DELETE /api/packs/{id}", func(w http.ResponseWriter, r *http.Request) {
		a.store.DeletePack(pathID(r))
		a.toolsChanged()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	// browser / credentials
	mux.HandleFunc("POST /api/browser/open", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ URL string }
		readJSON(r, &in)
		if in.URL != "" {
			in.URL = credential.ApplyDefaultScheme(in.URL)
		}
		if err := a.browser().OpenBrowser(in.URL); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/credentials", func(w http.ResponseWriter, r *http.Request) {
		cs := a.store.AllCookies()
		domains := map[string]int{}
		for _, c := range cs {
			domains[strings.TrimPrefix(c.Domain, ".")]++
		}
		writeJSON(w, 200, map[string]any{"domains": domains, "count": len(cs)})
	})
	mux.HandleFunc("DELETE /api/credentials", func(w http.ResponseWriter, r *http.Request) {
		a.store.ClearCookies()
		_ = a.login().ClearAllSiteHeaders()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	// export / import
	mux.HandleFunc("GET /api/export", func(w http.ResponseWriter, r *http.Request) {
		b, err := a.transfer().Export()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="action2mcp-%s.a2m"`, time.Now().Format("20060102-1504")))
		w.Write(b)
	})
	mux.HandleFunc("POST /api/import", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
		res, err := a.transfer().Import(b)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
		go func() { time.Sleep(200 * time.Millisecond); a.shutdown(); a.exit() }()
	})

	a.registerV2(mux)
	a.registerMW(mux)
	a.registerEnvServices(mux)

	// MCP
	mux.HandleFunc("POST /mcp", a.mcpServer().ServeHTTP)
	mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) { a.sessions.ServeStream(w, r, a.quit) })
	mux.HandleFunc("DELETE /mcp", a.sessions.ServeDelete)

	// settings (MCP exposure mode, built-in 录制分析 pack, approval timeout)
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.settingsView())
	})
	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			MCPMode             *string         `json:"mcp_mode"`
			RecAnalysis         *bool           `json:"rec_analysis"`
			ApprovalTimeoutSecs json.RawMessage `json:"approval_timeout_secs"`
			UpdateSource        *string         `json:"update_source"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		if in.MCPMode == nil && in.RecAnalysis == nil && in.ApprovalTimeoutSecs == nil && in.UpdateSource == nil {
			writeErr(w, 400, errors.New("没有要更新的设置"))
			return
		}
		updates := map[string]string{}
		if in.MCPMode != nil {
			if *in.MCPMode != mcp.ModeTiered && *in.MCPMode != mcp.ModeFlat {
				writeErr(w, 400, errors.New("mcp_mode 只能是 tiered 或 flat"))
				return
			}
			updates["mcp_mode"] = *in.MCPMode
		}
		if in.RecAnalysis != nil {
			v := "off"
			if *in.RecAnalysis {
				v = "on"
			}
			updates[analysis.SettingEnabled] = v
		}
		if in.ApprovalTimeoutSecs != nil {
			var secs int
			if err := json.Unmarshal(in.ApprovalTimeoutSecs, &secs); err != nil || secs < 30 || secs > 1800 {
				writeErr(w, 400, errors.New("approval_timeout_secs 必须是 30–1800 的整数"))
				return
			}
			updates["approval_timeout_secs"] = strconv.Itoa(secs)
		}
		if in.UpdateSource != nil {
			v := strings.ToLower(strings.TrimSpace(*in.UpdateSource))
			if v != updater.SourceAuto && v != updater.SourceGitee && v != updater.SourceGitHub {
				writeErr(w, 400, errors.New("update_source 只能是 auto、gitee 或 github"))
				return
			}
			updates["update_source"] = v
		}
		if err := a.store.SetSettings(updates); err != nil {
			writeErr(w, 500, err)
			return
		}
		a.toolsChanged()
		writeJSON(w, 200, a.settingsView())
	})
	// Approval routes apply their strict JSON guard before the legacy console guard.
	console := http.NewServeMux()
	a.registerApprovals(console)
	console.Handle("/", localOnly(mux))
	return console
}

// buildRequestDraft is the POST /api/requests/{id}/draft path: chosen fields become
// template params, secrets become {{secret.X}}, and the tool is not saved yet.
func (a *Server) buildRequestDraft(q *recording.Request, params []execution.Candidate) (*execution.Tool, error) {
	t, err := execution.BuildDraft(q, a.analysis().PrepareDraft(q, params))
	if err != nil {
		return nil, err
	}
	t.Name = execution.SuggestToolName(q)
	if rec, err := a.store.GetRecording(q.RecordingID); err == nil && rec != nil {
		t.Title = rec.Name
	}
	t.SourceReqID = q.ID
	if !execution.IsFlowMethod(t.Method) {
		if svcs, err := a.store.ListEnvServices(); err == nil && len(svcs) > 0 {
			if sv, _ := execution.MatchEnvService(svcs, q.URL); sv != nil {
				t.Config.EnvService = sv.Name
				for _, p := range t.Params {
					if p.Name == execution.DefaultEnvParamName {
						t.Config.EnvParam = "target_env"
						break
					}
				}
			}
		}
	}
	return t, nil
}

func (a *Server) settingsView() map[string]any {
	src := updater.NormalizeSource(a.store.GetSetting("update_source", updater.SourceAuto))
	return map[string]any{"mcp_mode": a.mcpServer().Mode(), "rec_analysis": a.analysis().Enabled(),
		"approval_timeout_secs": int(a.store.ApprovalTimeout() / time.Second), "update_source": src}
}

func fillFlowDefaultArgs(t *execution.Tool, in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	if t == nil {
		return out
	}
	for _, p := range t.Params {
		v, ok := out[p.Name]
		if ok && v != nil {
			continue
		}
		if p.TestValue != "" {
			out[p.Name] = p.TestValue
		} else if p.Default != "" {
			out[p.Name] = p.Default
		}
	}
	return out
}

func (a *Server) sampleOutputForTool(t *execution.Tool) (any, string) {
	if t == nil {
		return nil, ""
	}
	scrub := func(s string) string {
		if a.vault != nil {
			return a.vault.Scrub(s)
		}
		return s
	}
	parsePreview := func(raw string) any {
		raw = strings.TrimSpace(scrub(raw))
		if raw == "" {
			return nil
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			return summarizeSampleJSON(parsed, 0)
		}
		if len(raw) > 2000 {
			return raw[:2000] + "\n...（已截断）"
		}
		return raw
	}
	if t.SourceReqID > 0 {
		if q, err := a.store.GetRequest(t.SourceReqID); err == nil && q != nil && strings.TrimSpace(q.RespBody) != "" {
			if prev := parsePreview(q.RespBody); prev != nil {
				return prev, "recording"
			}
		}
	}
	if strings.TrimSpace(t.Config.SampleOutput) != "" {
		if prev := parsePreview(t.Config.SampleOutput); prev != nil {
			return prev, "cached"
		}
	}
	return nil, ""
}

func summarizeSampleJSON(v any, depth int) any {
	if depth > 6 {
		return "..."
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = summarizeSampleJSON(val, depth+1)
		}
		return out
	case []any:
		if len(x) == 0 {
			return []any{}
		}
		limit := 2
		if len(x) < limit {
			limit = len(x)
		}
		out := make([]any, 0, limit+1)
		for i := 0; i < limit; i++ {
			out = append(out, summarizeSampleJSON(x[i], depth+1))
		}
		if len(x) > limit {
			out = append(out, fmt.Sprintf("...（共 %d 项，示例仅展示前 %d 项）", len(x), limit))
		}
		return out
	case string:
		if len(x) > 400 {
			return x[:400] + "..."
		}
		return x
	default:
		return v
	}
}

func (a *Server) auditGenericHTTP(eng *execution.Engine, t *execution.Tool, client, service, env, toolName, action, perm string, allowed bool, summary, full string, ms int64) {
	if a == nil || a.store == nil {
		return
	}
	scrub := func(s string) string {
		if eng != nil {
			return eng.ScrubApprovalText(s, eng.McpToolSecrets(t))
		}
		if a.vault != nil {
			return a.vault.Scrub(s)
		}
		return s
	}
	clip := func(s string, maxRunes int) string {
		s = scrub(s)
		if r := []rune(s); len(r) > maxRunes {
			return string(r[:maxRunes]) + "…"
		}
		return s
	}
	target := "http:" + service
	if env != "" {
		target += "/" + env
	}
	a.store.AppendAudit(store.AuditEntry{
		Client:     clip(client, 80),
		MW:         clip(target, 80),
		Tool:       clip(toolName, 64),
		Action:     scrub(strings.TrimSpace(action)),
		Perm:       clip(perm, 32),
		Allowed:    allowed,
		Result:     clip(summary, 300),
		ResultFull: scrub(full),
		MS:         ms,
	})
}
