package result

import (
	"action2mcp/internal/domain"
	"action2mcp/internal/htmlmd"
	"encoding/json"
	"html"
	"regexp"
	"strconv"
	"strings"
)

const (
	presentFallbackEmpty     = "[提示] 页面内容过少或主要由脚本生成，已返回原始 HTML。"
	presentFallbackMiss      = "[提示] 指定区域未匹配到内容，已返回原始 HTML。"
	presentFallbackBadSel    = "[提示] CSS 选择器无效，已返回原始 HTML。"
	presentVisibleMin        = 200
	presentRawMinBytes       = 2048
	presentAlertRemainMax    = 80
	presentMaxScriptForAlert = 2048
)

// Present cleans HTML, detects business failures, and truncates
// HTTP results. It runs after login retry and before secret scrub. WS tools
// with an SQL guard, and results that already carry a non-success Outcome,
// are left alone. HTTP tools are truncated to MaxHTTPBytes; WS tools are not.
func Present(cfg Config, res *Response) {
	if res == nil {
		return
	}
	if cfg.WebSocket && cfg.SQLGuard {
		return
	}
	if res.Outcome != "" && res.Outcome != outcomeSuccess {
		return
	}
	if res.Error != "" && res.Outcome == "" && res.Body == "" {
		return
	}
	raw := res.Body
	ct := ""
	if res.Headers != nil {
		ct = headerGet(res.Headers, "Content-Type")
	}
	if !cfg.WebSocket && res.Truncated && isJSONContentType(ct) {
		res.Body = "null"
		res.jsonLimit = &jsonLimit{reason: "response_body_limit"}
		return
	}
	kind := htmlmd.ClassifyToolResult(ct, raw)
	format := cfg.resultFormat()
	detect := cfg.detectFailureEnabled()
	httpStatusOK := res.Status < 400
	if kind == htmlmd.ResultJSON || (!cfg.WebSocket && len(raw) > MaxHTTPBytes &&
		(isJSONContentType(ct) || json.Valid([]byte(strings.TrimPrefix(raw, "\ufeff"))))) {
		if detect && httpStatusOK {
			if text, fail := detectJSONBusinessFailure(raw); fail {
				res.Body, res.Error, res.Outcome = text, "", outcomeBusinessError
			}
		}
		if !cfg.WebSocket && len(res.Body) > MaxHTTPBytes {
			res.limitJSON(raw)
		}
		return
	}

	var view htmlmd.HTMLView
	var cleanErr error
	cleaned := false
	if kind == htmlmd.ResultHTML && (format != resultFormatRaw || detect) {
		sel := ""
		if format == resultFormatSelector {
			sel = strings.TrimSpace(cfg.ResultSelector)
		}
		view, cleanErr = htmlmd.CleanHTMLToMarkdown(raw, sel)
		cleaned = cleanErr == nil
	}

	if detect && httpStatusOK && kind == htmlmd.ResultHTML {
		// Alert "is this the whole page?" must use the full document.
		// A short selector excerpt would otherwise look like a failure
		// even when the rest of the page has real content.
		judgeView, judgeOK := view, cleaned
		if format == resultFormatSelector && strings.TrimSpace(cfg.ResultSelector) != "" {
			if full, err := htmlmd.CleanHTMLToMarkdown(raw, ""); err == nil {
				judgeView, judgeOK = full, true
			}
		}
		if msg, fail := detectHTMLAlertFailure(raw, judgeView, judgeOK); fail {
			res.Body = "业务失败：" + msg
			res.Error = ""
			res.Outcome = outcomeBusinessError
			return
		}
	}

	presented := raw
	note := ""
	if kind == htmlmd.ResultHTML && format != resultFormatRaw {
		sel := strings.TrimSpace(cfg.ResultSelector)
		if cleanErr != nil && format == resultFormatSelector {
			note = presentFallbackBadSel
			presented = raw
		} else if cleaned && format == resultFormatSelector && sel != "" && !view.SelectorHit {
			note = presentFallbackMiss
			presented = raw
		} else if cleaned && format != resultFormatSelector && view.VisibleChars < presentVisibleMin && len(raw) > presentRawMinBytes {
			note = presentFallbackEmpty
			presented = raw
		} else if cleaned {
			presented = view.Markdown
		}
	}
	if note != "" {
		presented = note + "\n" + presented
	}
	if !cfg.WebSocket {
		presented = truncatePresented(presented, res)
	}
	res.Body = presented
}

func truncatePresented(s string, res *Response) string {
	if len(s) > MaxHTTPBytes {
		res.Truncated = true
	}
	return truncate(s, MaxHTTPBytes)
}

// ---------- HTML alert failure ----------

var (
	scriptBlockRe = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
	alertCallRe   = regexp.MustCompile(`(?i)(?:window\s*\.\s*)?alert\s*\(\s*(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|` + "`" + `((?:\\.|[^\\` + "`" + `])*)` + "`" + `)\s*\)`)
	locationRe    = regexp.MustCompile(`(?i)(?:window\s*\.\s*)?location(?:\s*\.\s*href)?`)
	redirectNoise = regexp.MustCompile(`(?i)^(跳转|返回|redirect|window\.?location|location\.href|please\s*wait|正在跳转|请稍候)*$`)
)

func detectHTMLAlertFailure(raw string, view htmlmd.HTMLView, haveView bool) (string, bool) {
	msg := pickAlertMessage(raw)
	if msg == "" {
		return "", false
	}
	if !haveView {
		v, err := htmlmd.CleanHTMLToMarkdown(raw, "")
		if err != nil {
			// Unparseable HTML with an alert: treat as failure only if the
			// visible remainder would be tiny; be conservative and fail.
			return msg, true
		}
		view = v
	}
	remain := remainingVisibleAfterAlert(view.VisibleChars, view.Markdown, msg)
	if remain >= presentAlertRemainMax {
		return "", false
	}
	return msg, true
}

func pickAlertMessage(raw string) string {
	var preferred, first string
	preferredDist := int(^uint(0) >> 1)
	for _, m := range scriptBlockRe.FindAllStringSubmatch(raw, -1) {
		body := m[1]
		if len(body) > presentMaxScriptForAlert {
			continue
		}
		locs := locationRe.FindAllStringIndex(body, -1)
		for _, am := range alertCallRe.FindAllStringSubmatchIndex(body, -1) {
			text := unescapeAlertText(alertTextAt(body, am))
			if strings.TrimSpace(text) == "" {
				continue
			}
			if first == "" {
				first = text
			}
			if len(locs) == 0 {
				continue
			}
			dist := alertLocationDist(am[0], am[1], locs)
			if preferred == "" || dist < preferredDist {
				preferred = text
				preferredDist = dist
			}
		}
	}
	return firstNonEmpty(preferred, first)
}

func alertTextAt(body string, am []int) string {
	for g := 1; g <= 3; g++ {
		lo, hi := am[g*2], am[g*2+1]
		if lo >= 0 && hi >= lo && hi <= len(body) {
			return body[lo:hi]
		}
	}
	return ""
}

func alertLocationDist(start, end int, locs [][]int) int {
	best := int(^uint(0) >> 1)
	for _, loc := range locs {
		var d int
		if end <= loc[0] {
			d = loc[0] - end
		} else if loc[1] <= start {
			d = start - loc[1]
		} else {
			d = 0
		}
		if d < best {
			best = d
		}
	}
	return best
}

func unescapeAlertText(s string) string {
	s = strings.NewReplacer(
		`\n`, "\n",
		`\r`, "\r",
		`\t`, "\t",
		`\'`, "'",
		`\"`, `"`,
		"\\`", "`",
		`\\`, `\`,
	).Replace(s)
	return strings.TrimSpace(html.UnescapeString(s))
}

func remainingVisibleAfterAlert(visible int, md, alert string) int {
	if strings.TrimSpace(alert) == "" {
		return visible
	}
	// Same visible-character definition as the empty-page fallback.
	// Link URLs are not content; a long href must not hide a real alert,
	// and 80 or more remaining characters are never a failure.
	stripped := strings.ReplaceAll(md, alert, "")
	n := htmlmd.CountVisibleMarkdown(stripped)
	if n >= presentAlertRemainMax {
		return n
	}
	plain := strings.TrimSpace(regexp.MustCompile(`[#*_\x60[\]()|>-]+`).ReplaceAllString(stripped, " "))
	plain = strings.Join(strings.Fields(plain), "")
	if plain == "" || redirectNoise.MatchString(plain) {
		return 0
	}
	return n
}

// ---------- JSON business failure ----------

var (
	jsonSuccessCodes = map[string]bool{
		"0": true, "00": true, "0000": true, "000000": true,
		"200": true, "204": true,
		"ok": true, "success": true, "succ": true, "succeed": true, "succeeded": true,
		"true": true,
	}
	jsonFailStrings = map[string]bool{
		"fail": true, "failed": true, "failure": true,
		"error": true, "err": true, "no": true, "false": true,
	}
	jsonEnterpriseCodeRe = regexp.MustCompile(`^[A-Za-z]{2,}[A-Za-z0-9_-]*[0-9]{4,}$`)
	jsonMsgKeys          = []string{"message", "msg", "errMsg", "errmsg", "errorMessage", "error_message", "error"}
	jsonCodeKeys         = []string{"code", "errcode", "errorCode", "errCode"}
)

func detectJSONBusinessFailure(raw string) (string, bool) {
	trim := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	var v any
	if err := json.Unmarshal([]byte(trim), &v); err != nil {
		return "", false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	suc, hasSuc := jsonBoolField(obj, "success")
	okv, hasOK := jsonBoolField(obj, "ok")
	if (hasSuc && suc) || (hasOK && okv) {
		return "", false
	}
	if (hasSuc && !suc) || (hasOK && !okv) {
		return formatBusinessFailure(jsonMessage(obj), jsonCodeString(obj), raw), true
	}

	codeVal, codeKey := jsonFirstCode(obj)
	statusVal, hasStatus := obj["status"]
	if codeKey == "" && hasStatus {
		if s, isStr := jsonStringish(statusVal); isStr && isFailString(s) {
			codeVal = s
			codeKey = "status"
		}
	}
	if codeKey == "" {
		return "", false
	}
	if isSuccessCode(codeVal) {
		return "", false
	}
	msg := jsonMessage(obj)
	if s, isStr := jsonStringish(codeVal); isStr {
		if isFailString(s) || isFailPrefix(s) || jsonEnterpriseCodeRe.MatchString(s) {
			return formatBusinessFailure(msg, s, raw), true
		}
		// Numeric strings such as "500" fall through to the integer rule.
	}
	if n, isInt := jsonIntish(codeVal); isInt {
		if (n < 0 || (n >= 400 && n <= 599)) && strings.TrimSpace(msg) != "" {
			return formatBusinessFailure(msg, strconv.FormatInt(n, 10), raw), true
		}
	}
	return "", false
}

func formatBusinessFailure(msg, code, raw string) string {
	text := strings.TrimSpace(msg)
	if text == "" {
		text = strings.TrimSpace(code)
	}
	if text == "" {
		return "业务失败\n" + raw
	}
	return "业务失败：" + text + "\n" + raw
}

func jsonBoolField(obj map[string]any, key string) (value, ok bool) {
	v, exists := obj[key]
	if !exists || v == nil {
		return false, false
	}
	b, is := v.(bool)
	if !is {
		return false, false
	}
	return b, true
}

func jsonMessage(obj map[string]any) string {
	for _, k := range jsonMsgKeys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		if s, is := v.(string); is && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func jsonFirstCode(obj map[string]any) (any, string) {
	for _, k := range jsonCodeKeys {
		if v, ok := obj[k]; ok && v != nil {
			return v, k
		}
	}
	return nil, ""
}

func jsonCodeString(obj map[string]any) string {
	v, key := jsonFirstCode(obj)
	if key == "" {
		return ""
	}
	if s, ok := jsonStringish(v); ok {
		return s
	}
	if n, ok := jsonIntish(v); ok {
		return strconv.FormatInt(n, 10)
	}
	return strings.TrimSpace(domain.ArgumentText(v))
}

func jsonStringish(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	return s, true
}

func jsonIntish(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}

func isSuccessCode(v any) bool {
	if s, ok := jsonStringish(v); ok {
		return jsonSuccessCodes[strings.ToLower(strings.TrimSpace(s))]
	}
	if n, ok := jsonIntish(v); ok {
		return n == 0 || n == 200 || n == 204
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func isFailString(s string) bool {
	return jsonFailStrings[strings.ToLower(strings.TrimSpace(s))]
}

func isFailPrefix(s string) bool {
	u := strings.ToUpper(strings.TrimSpace(s))
	return strings.HasPrefix(u, "ERR") || strings.HasPrefix(u, "FAIL") || strings.HasPrefix(u, "ERROR")
}

// ---------- annotations ----------

// Config contains only presentation policy; no executable request or credentials.
type Config struct {
	ResultFormat, ResultSelector string
	DetectFailure                *bool
	WebSocket, SQLGuard          bool
}

// Response is the presentation projection of an execution result. Present never
// changes transport status/headers or private redirect/login metadata.
type Response struct {
	Status         int
	Body           string
	Headers        map[string]string
	Error, Outcome string
	Truncated      bool
	jsonLimit      *jsonLimit
}

const (
	MaxHTTPBytes         = 60 * 1024
	resultFormatAuto     = "auto"
	resultFormatRaw      = "raw"
	resultFormatSelector = "selector"
	outcomeSuccess       = "success"
	outcomeBusinessError = "business_error"
)

func (c Config) resultFormat() string {
	switch strings.ToLower(strings.TrimSpace(c.ResultFormat)) {
	case "", resultFormatAuto:
		return resultFormatAuto
	case resultFormatRaw:
		return resultFormatRaw
	case resultFormatSelector:
		return resultFormatSelector
	default:
		return resultFormatAuto
	}
}
func (c Config) detectFailureEnabled() bool {
	return c.DetectFailure == nil || *c.DetectFailure
}

func headerGet(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "\n…[已截断]"
	}
	return s
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
