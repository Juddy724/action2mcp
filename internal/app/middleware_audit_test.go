package app

import (
	"action2mcp/internal/mwconfig"
	"action2mcp/internal/pagination"
	"action2mcp/internal/store"
	"action2mcp/internal/vault"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMiddlewareAuditExecutionResult(t *testing.T) {
	fake := newCountingWS(1)
	fake.token = privateTestValue(t)
	cookie := "session-" + privateTestValue(t)
	const tail = "end-of-actual-result"
	fake.businessRows = []any{map[string]any{
		"C_1": 42, "C_2": strings.Repeat("业务数据", 230) + fake.token + " " + cookie + " " + tail,
	}}
	s := fake.start(t)
	a := approvalTestApp(t)
	a.cfg.Port = 7788
	m := saveSQLConsoleCookie(t, a, fake, s.URL, cookie, false)
	m = setSQLConsoleApproval(t, a, m, "off")
	relogins := 0
	a.wsReloginHook = func() error {
		relogins++
		return a.loginRuntime().HarvestRequestHeader("", s.URL, "sso-epctoken", fake.token)
	}
	statement := "SELECT id FROM t WHERE code='" + strings.Repeat("lookup-value", 60) + "' LIMIT 1"
	reply, err := invokeTool(a, t.Context(), mwconfig.WSSQLQueryTool, map[string]any{
		"middleware": m.Name, "database": "orders", "sql": statement,
	})
	out := unpackApprovalReply(reply, err)
	if out.isError || !strings.Contains(out.text, tail) || !strings.Contains(out.text, fake.token) {
		t.Fatal("fixture did not return the complete SQL result to the MCP caller")
	}
	if relogins != 1 || !strings.Contains(out.text, "已自动重新登录") {
		t.Fatal("audit fixture did not exercise credential recovery")
	}

	handler := a.Handler()
	pageResponse := consoleListResponse(handler, http.MethodGet, "/api/middleware/audit?page=1", "")
	page := decodeConsoleList[pagination.Result[store.AuditEntry]](t, pageResponse)
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("audit page = %+v", page.Bounds)
	}
	entry := page.Items[0]
	if entry.Action != "orders: "+statement || !entry.HasFullResult || !strings.Contains(entry.ResultPreview, "业务数据") {
		t.Fatal("complete operation or execution preview is missing from the audit row")
	}
	if strings.Contains(pageResponse.Body.String(), tail) || strings.Contains(pageResponse.Body.String(), fake.token) {
		t.Fatal("audit listing leaked the full result or credentials")
	}

	url := fmt.Sprintf("/api/middleware/audit/%d/result", entry.ID)
	full := decodeConsoleList[struct {
		Result    string `json:"result"`
		Truncated bool   `json:"truncated"`
	}](t, consoleListResponse(handler, http.MethodPost, url, "{}"))
	want := strings.NewReplacer(fake.token, vault.Mask, cookie, vault.Mask).Replace(out.text)
	if full.Truncated || full.Result != want {
		t.Fatal("stored result differs from the execution result after credential scrubbing")
	}
	request := httptest.NewRequest(http.MethodPost, "http://localhost:7788"+url, strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("result without a console origin returned %d", response.Code)
	}
}

func TestMiddlewareAuditKeepsLegacyRowsAndBoundsStoredResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE mw_audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, client TEXT, mw TEXT, tool TEXT, action TEXT, perm TEXT, allowed INTEGER, result TEXT, ms INTEGER);
INSERT INTO mw_audit VALUES(1,'2026-01-01','fixture','demo','db_query','SELECT id','查询',1,'成功',12);
PRAGMA user_version=13;`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	rows := st.ListAudit("demo", 10)
	if len(rows) != 1 || rows[0].Result != "成功" || rows[0].HasFullResult || rows[0].ResultPreview != "" {
		t.Fatalf("legacy audit row did not survive: %+v", rows)
	}

	st.AppendAudit(store.AuditEntry{MW: "demo", Result: "成功", ResultFull: strings.Repeat("结果", 180000) + "unretained-tail"})
	rows = st.ListAudit("demo", 10)
	if len(rows) != 2 || !rows[0].HasFullResult || len(rows[0].ResultPreview) >= 2100 {
		t.Fatal("output was not bounded in the audit listing")
	}
	full, truncated, err := st.AuditResult(rows[0].ID)
	if err != nil || !truncated || !utf8.ValidString(full) || strings.Contains(full, "unretained-tail") {
		t.Fatal("the retained result exceeded the approval cap or broke UTF-8")
	}
}
