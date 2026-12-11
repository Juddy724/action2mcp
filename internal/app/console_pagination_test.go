package app

import (
	"action2mcp/internal/approval"
	"action2mcp/internal/execution"
	"action2mcp/internal/pagination"
	"action2mcp/internal/recording"
	"action2mcp/internal/store"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func consoleListResponse(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://localhost:7788"+path, strings.NewReader(body))
	request.Header.Set("Origin", "http://localhost:7788")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeConsoleList[T any](t *testing.T, response *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if response.Code != http.StatusOK {
		t.Fatalf("status %d: %s", response.Code, response.Body)
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestConsolePagination(t *testing.T) {
	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Shutdown()
	a.cfg.Port = 7788
	handler := a.Handler()
	get := func(path string) *httptest.ResponseRecorder {
		return consoleListResponse(handler, http.MethodGet, path, "")
	}
	for i := 1; i <= 103; i++ {
		if _, err := a.store.CreateRecording(fmt.Sprintf("recording-%03d", i), ""); err != nil {
			t.Fatal(err)
		}
		if i <= 55 {
			tool := &execution.Tool{Name: fmt.Sprintf("tool_%03d", i), Method: "GET", URL: "https://example.com/read", Title: "查询", Approval: "off"}
			if i == 55 {
				tool.Title, tool.Method, tool.Approval = "匹配标题", "POST", "always"
			}
			if err := a.store.SaveTool(tool); err != nil {
				t.Fatal(err)
			}
			a.store.AppendAudit(store.AuditEntry{MW: "demo", Action: fmt.Sprintf("query-%03d", i), Allowed: true})
		}
	}
	t.Run("legacy responses and supported page sizes", func(t *testing.T) {
		if legacy := decodeConsoleList[[]recording.Recording](t, get("/api/recordings")); len(legacy) != 103 {
			t.Fatalf("legacy recording total = %d", len(legacy))
		}
		for _, tc := range []struct {
			query             string
			page, size, count int
			first             string
		}{
			{"?page=1", 1, 25, 25, "recording-103"},
			{"?page=2&page_size=50", 2, 50, 50, "recording-053"},
			{"?page=999&page_size=100", 2, 100, 3, "recording-003"},
		} {
			got := decodeConsoleList[pagination.Result[recording.Recording]](t, get("/api/recordings"+tc.query))
			if got.Page != tc.page || got.PageSize != tc.size || got.Total != 103 || len(got.Items) != tc.count || got.Items[0].Name != tc.first {
				t.Fatalf("bad page for %s: bounds=%+v items=%d", tc.query, got.Bounds, len(got.Items))
			}
		}
		if response := get("/api/recordings?page=1&page_size=10"); response.Code != http.StatusBadRequest {
			t.Fatalf("unsupported page size: HTTP %d", response.Code)
		}
	})
	t.Run("search and filtering run across the tool catalog", func(t *testing.T) {
		type list struct {
			pagination.Result[execution.Tool]
			MatchedIDs []int64 `json:"matched_ids"`
		}
		page := decodeConsoleList[list](t, get("/api/tools?page=2&sort=name&dim=host&group=example.com"))
		if page.Total != 55 || len(page.Items) != 25 || len(page.MatchedIDs) != 55 || page.Items[0].Name != "tool_026" {
			t.Fatalf("tools page bounds=%+v items=%d", page.Bounds, len(page.Items))
		}
		search := decodeConsoleList[list](t, get("/api/tools?page=2&q=%E5%8C%B9%E9%85%8D%E6%A0%87%E9%A2%98&filter=write"))
		if search.Page != 1 || search.Total != 1 || len(search.Items) != 1 || search.Items[0].Name != "tool_055" {
			t.Fatalf("wrong tool match: %+v", search)
		}
	})
	t.Run("audit pages honor the middleware filter", func(t *testing.T) {
		a.store.AppendAudit(store.AuditEntry{MW: "other", Action: "excluded"})
		page := decodeConsoleList[pagination.Result[store.AuditEntry]](t, get("/api/middleware/audit?page=3&mw=demo"))
		if page.Total != 55 || len(page.Items) != 5 || page.Items[0].Action != "query-005" {
			t.Fatalf("wrong audit page: %+v", page)
		}
	})
	t.Run("approval history excludes pending rows", func(t *testing.T) {
		for i := 0; i < 31; i++ {
			record := &approval.Record{Tool: fmt.Sprintf("tool_%03d", i)}
			if err := a.store.Approvals.Insert(record); err != nil {
				t.Fatal(err)
			}
			if i < 30 {
				record.Status = "approved"
				if err := a.store.Approvals.Finish(record); err != nil {
					t.Fatal(err)
				}
			}
		}
		response := consoleListResponse(handler, http.MethodPost, "/api/approvals/list?page=2", `{"status":"history"}`)
		page := decodeConsoleList[pagination.Result[approval.Record]](t, response)
		if page.Total != 30 || len(page.Items) != 5 || page.Items[0].Tool != "tool_004" {
			t.Fatalf("wrong approval history: %+v", page)
		}
	})
	t.Run("request pages honor notes and legacy login detection", func(t *testing.T) {
		id, err := a.store.CreateRecording("requests", "")
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 56; i++ {
			q := recording.Request{RecordingID: id, Seq: i, Method: "GET", URL: fmt.Sprintf("https://example.com/request/%d", i), Noise: i > 28, NoiseReason: "静态资源"}
			if i == 56 {
				q.Method, q.ReqBody = "POST", `{"username":"test","password":"fixture"}`
			}
			if err := a.store.InsertRequest(&q); err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				moveToNoise := true
				if err := a.store.SetRequestNote(recording.Note{RequestID: q.ID, RecordingID: id, Category: "noise", Source: "user", NoiseOverride: &moveToNoise}); err != nil {
					t.Fatal(err)
				}
			}
		}
		type requestPage struct {
			pagination.Bounds
			Requests     []recording.Request `json:"requests"`
			NoiseReasons map[string]int      `json:"noise_reasons"`
		}
		path := fmt.Sprintf("/api/recordings/%d?page=2&group=", id)
		business := decodeConsoleList[requestPage](t, get(path+"business"))
		if business.Total != 28 || len(business.Requests) != 3 || !business.Requests[2].IsLogin || business.Requests[2].Noise {
			t.Fatalf("login request moved to the wrong page: %+v", business)
		}
		noise := decodeConsoleList[requestPage](t, get(path+"noise"))
		if noise.Total != 28 || len(noise.Requests) != 3 || noise.NoiseReasons["手动判定为无关"] != 1 || noise.Requests[2].Seq != 55 {
			t.Fatalf("wrong noise page: %+v", noise)
		}
	})
}
