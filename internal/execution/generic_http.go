package execution

import (
	"action2mcp/internal/credential"
	"action2mcp/internal/domain"
	"action2mcp/internal/result"
	"action2mcp/internal/vault"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

type genericHTTPMeta struct {
	Service string
	Env     string
	URI     string
}

var allowedGenericHTTPMethods = map[string]bool{
	"GET":    true,
	"HEAD":   true,
	"POST":   true,
	"PUT":    true,
	"PATCH":  true,
	"DELETE": true,
}

var prodEnvTokens = map[string]bool{
	"prod":       true,
	"prd":        true,
	"production": true,
	"online":     true,
	"live":       true,
	"release":    true,
}

var forbiddenCallerHeaders = map[string]bool{
	"origin":           true,
	"referer":          true,
	"x-forwarded-for":  true,
	"x-forwarded-host": true,
	"x-forwarded-proto": true,
	"x-real-ip":        true,
}

var safeTraceHeaderAllow = map[string]bool{
	"traceid":           true,
	"trace-id":          true,
	"x-trace-id":        true,
	"eagleeye-traceid":  true,
	"x-eagleeye-traceid": true,
	"x-b3-traceid":      true,
	"traceparent":       true,
	"tracestate":        true,
	"rpcid":             true,
	"rpc-id":            true,
	"x-rpc-id":          true,
	"eagleeye-rpcid":    true,
	"x-eagleeye-rpcid":  true,
	"x-b3-spanid":       true,
	"x-request-id":      true,
	"request-id":        true,
}

var blockedRespHeaders = map[string]bool{
	"set-cookie":          true,
	"set-cookie2":         true,
	"authorization":       true,
	"proxy-authenticate":  true,
	"www-authenticate":    true,
	"proxy-authorization": true,
	"cookie":              true,
}

var traceRespHeaderOrder = []string{
	"traceid",
	"trace-id",
	"x-trace-id",
	"eagleeye-traceid",
	"x-eagleeye-traceid",
	"x-b3-traceid",
	"x-request-id",
	"traceparent",
}

var rpcRespHeaderOrder = []string{
	"rpcid",
	"rpc-id",
	"x-rpc-id",
	"eagleeye-rpcid",
	"x-eagleeye-rpcid",
	"x-b3-spanid",
}

var traceBodyKeys = []string{"traceId", "trace_id", "traceID", "eagleeyeTraceId"}
var rpcBodyKeys = []string{"rpcId", "rpc_id", "rpcID", "eagleeyeRpcId"}

func (c *GenericHTTPConfig) AutoCSRFEnabled() bool {
	return c == nil || c.AutoCSRF == nil || *c.AutoCSRF
}

func (c *GenericHTTPConfig) AutoOriginEnabled() bool {
	return c == nil || c.AutoOrigin == nil || *c.AutoOrigin
}

func (c *GenericHTTPConfig) EffectiveAllowedMethods() []string {
	if c == nil || len(c.AllowedMethods) == 0 {
		return []string{"GET", "POST"}
	}
	return append([]string(nil), c.AllowedMethods...)
}

func (c *GenericHTTPConfig) EffectiveCSRFHeaders() []string {
	if c == nil || len(c.CSRFHeaders) == 0 {
		return []string{"xsrf-token"}
	}
	return append([]string(nil), c.CSRFHeaders...)
}

func (c *GenericHTTPConfig) EffectiveMaxTimeoutMS() int {
	if c == nil || c.MaxTimeoutMS <= 0 {
		return GenericHTTPTimeoutMaxDefaultMS
	}
	if c.MaxTimeoutMS < GenericHTTPTimeoutMinMS {
		return GenericHTTPTimeoutMinMS
	}
	if c.MaxTimeoutMS > GenericHTTPTimeoutHardMaxMS {
		return GenericHTTPTimeoutHardMaxMS
	}
	return c.MaxTimeoutMS
}

func (c *GenericHTTPConfig) EffectiveDefaultTimeoutMS() int {
	maxMS := c.EffectiveMaxTimeoutMS()
	if c == nil || c.DefaultTimeoutMS <= 0 {
		if GenericHTTPTimeoutDefaultMS < maxMS {
			return GenericHTTPTimeoutDefaultMS
		}
		return maxMS
	}
	if c.DefaultTimeoutMS < GenericHTTPTimeoutMinMS {
		return GenericHTTPTimeoutMinMS
	}
	if c.DefaultTimeoutMS > maxMS {
		return maxMS
	}
	return c.DefaultTimeoutMS
}

func NormalizeGenericHTTPConfig(c *GenericHTTPConfig) {
	if c == nil {
		return
	}
	c.AllowedServices = dedupTrimStrings(c.AllowedServices, false)
	c.DefaultService = strings.TrimSpace(c.DefaultService)
	methods := make([]string, 0, len(c.AllowedMethods))
	for _, m := range c.AllowedMethods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			methods = append(methods, m)
		}
	}
	c.AllowedMethods = dedupTrimStrings(methods, true)
	c.AllowedPathPrefixes = dedupTrimStrings(c.AllowedPathPrefixes, false)
	c.AllowedEnvs = dedupTrimStrings(c.AllowedEnvs, true)
	c.DeniedEnvs = dedupTrimStrings(c.DeniedEnvs, true)
	c.CSRFHeaders = dedupTrimStrings(c.CSRFHeaders, true)
}

func dedupTrimStrings(in []string, fold bool) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		key := s
		if fold {
			key = strings.ToLower(s)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func ValidateGenericHTTPConfig(c *GenericHTTPConfig) error {
	if c == nil {
		return errors.New("通用 HTTP 工具必须配置 generic_http 策略")
	}
	NormalizeGenericHTTPConfig(c)
	if len(c.AllowedServices) == 0 {
		return errors.New("通用 HTTP 工具至少需要配置一个允许的服务环境（allowed_services）")
	}
	if c.DefaultService != "" {
		found := false
		for _, svc := range c.AllowedServices {
			if svc == c.DefaultService {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("默认服务 %q 必须在 allowed_services 中", c.DefaultService)
		}
	}
	for _, m := range c.AllowedMethods {
		if !allowedGenericHTTPMethods[m] {
			return fmt.Errorf("不支持的 HTTP 方法 %q（仅允许 GET、HEAD、POST、PUT、PATCH、DELETE）", m)
		}
	}
	for _, prefix := range c.AllowedPathPrefixes {
		if !strings.HasPrefix(prefix, "/") || strings.HasPrefix(prefix, "//") {
			return fmt.Errorf("路径前缀 %q 必须以单个 / 开头", prefix)
		}
		if strings.ContainsAny(prefix, "\\?# \t\r\n") || hasASCIIControl(prefix) {
			return fmt.Errorf("路径前缀 %q 不能包含反斜杠、?、#、空白或控制字符", prefix)
		}
		if strings.Contains(prefix, "..") {
			return fmt.Errorf("路径前缀 %q 不能包含 ..", prefix)
		}
	}
	for _, h := range c.CSRFHeaders {
		if strings.ContainsAny(h, ": \t\r\n") || hasASCIIControl(h) {
			return fmt.Errorf("CSRF 请求头名称 %q 格式不正确", h)
		}
	}
	if c.MaxTimeoutMS != 0 && (c.MaxTimeoutMS < GenericHTTPTimeoutMinMS || c.MaxTimeoutMS > GenericHTTPTimeoutHardMaxMS) {
		return fmt.Errorf("max_timeout_ms 必须在 %d–%d 之间", GenericHTTPTimeoutMinMS, GenericHTTPTimeoutHardMaxMS)
	}
	if c.DefaultTimeoutMS != 0 {
		maxMS := c.EffectiveMaxTimeoutMS()
		if c.DefaultTimeoutMS < GenericHTTPTimeoutMinMS || c.DefaultTimeoutMS > maxMS {
			return fmt.Errorf("default_timeout_ms 必须在 %d–%d 之间", GenericHTTPTimeoutMinMS, maxMS)
		}
	}
	return nil
}

// ValidateGenericHTTPApproval enforces that prod-capable generic HTTP tools always require approval.
func ValidateGenericHTTPApproval(t *Tool) error {
	if t == nil || !IsGenericHTTPMethod(t.Method) || t.Config.GenericHTTP == nil {
		return nil
	}
	if t.Config.GenericHTTP.AllowProd && t.Approval != "always" {
		return errors.New("允许访问生产环境（allow_prod）的通用 HTTP 工具必须开启「每次都审批」")
	}
	return nil
}

// IsProdEnv reports whether an environment entry looks like a production environment.
func IsProdEnv(entry EnvEntry) bool {
	key := strings.ToLower(strings.TrimSpace(entry.Key))
	tokens := strings.FieldsFunc(key, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		if prodEnvTokens[tok] {
			return true
		}
	}
	label := strings.TrimSpace(entry.Label)
	if label != "" {
		label = strings.ReplaceAll(label, "非生产", "")
		label = strings.ReplaceAll(label, "非线上", "")
		if strings.Contains(label, "生产") || strings.Contains(label, "线上") {
			return true
		}
	}
	return false
}

// EnvAllowed checks allow_prod, denied_envs, and allowed_envs against an environment entry.
func (c *GenericHTTPConfig) EnvAllowed(entry EnvEntry) (bool, string) {
	if c == nil {
		return false, "通用 HTTP 策略缺失"
	}
	if !c.AllowProd && IsProdEnv(entry) {
		return false, fmt.Sprintf("环境 %q 属于生产环境，当前工具已禁止访问生产环境", entry.Key)
	}
	for _, d := range c.DeniedEnvs {
		if strings.EqualFold(entry.Key, d) {
			return false, fmt.Sprintf("环境 %q 已被当前工具的禁用列表拦截", entry.Key)
		}
	}
	if len(c.AllowedEnvs) > 0 {
		ok := false
		for _, a := range c.AllowedEnvs {
			if strings.EqualFold(entry.Key, a) {
				ok = true
				break
			}
		}
		if !ok {
			return false, fmt.Sprintf("环境 %q 不在当前工具允许的环境列表中", entry.Key)
		}
	}
	return true, ""
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasForbiddenEncodedSeq(s string) bool {
	low := strings.ToLower(s)
	for _, seq := range []string{"%2f", "%5c", "%00", "%0d", "%0a"} {
		if strings.Contains(low, seq) {
			return true
		}
	}
	return false
}

func validatePathSegments(pathStr string) error {
	if !strings.HasPrefix(pathStr, "/") || strings.HasPrefix(pathStr, "//") {
		return errors.New("uri 路径必须以单个 / 开头，禁止协议相对地址 //")
	}
	if strings.Contains(pathStr, "\\") {
		return errors.New("uri 路径不允许包含反斜杠 \\")
	}
	for _, seg := range strings.Split(pathStr, "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." || strings.HasPrefix(seg, ".;") || strings.HasPrefix(seg, "..;") {
			return errors.New("uri 路径不允许包含 . 或 .. 等路径穿越片段")
		}
	}
	return nil
}

// ValidateRelativeURI strictly validates a caller-supplied relative URI to prevent SSRF and traversal.
func ValidateRelativeURI(raw string) (pathPart, rawQuery string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("uri 不能为空")
	}
	if hasASCIIControl(raw) {
		return "", "", errors.New("uri 不允许包含换行或控制字符")
	}
	if strings.Contains(raw, "#") {
		return "", "", errors.New("uri 不允许包含 # 锚点")
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		pathPart = raw[:i]
		rawQuery = raw[i+1:]
	} else {
		pathPart = raw
	}
	if !strings.HasPrefix(pathPart, "/") || strings.HasPrefix(pathPart, "//") {
		return "", "", errors.New("uri 必须是以单个 / 开头的相对路径（不能包含协议、域名或 //）")
	}
	if strings.Contains(pathPart, "://") || strings.Contains(pathPart, "\\") || strings.Contains(pathPart, "@") {
		return "", "", errors.New("uri 路径包含非法字符（禁止 ://、\\、@）")
	}
	for _, r := range pathPart {
		if unicode.IsSpace(r) {
			return "", "", errors.New("uri 路径不允许包含空白字符")
		}
	}
	if hasForbiddenEncodedSeq(pathPart) {
		return "", "", errors.New("uri 路径不允许包含编码后的斜杠、反斜杠或控制字符")
	}
	// Check raw path, single-decoded path, and double-decoded path against traversal.
	cur := pathPart
	for pass := 0; pass < 3; pass++ {
		if err := validatePathSegments(cur); err != nil {
			return "", "", err
		}
		if pass == 2 {
			break
		}
		next, uerr := url.PathUnescape(cur)
		if uerr != nil || next == cur {
			break
		}
		if hasASCIIControl(next) {
			return "", "", errors.New("uri 路径解码后包含控制字符")
		}
		cur = next
	}
	parsed, perr := url.Parse(raw)
	if perr != nil {
		return "", "", fmt.Errorf("uri 格式不正确：%w", perr)
	}
	if parsed.Scheme != "" || parsed.Host != "" || parsed.Opaque != "" || parsed.User != nil {
		return "", "", errors.New("uri 只能是相对路径，禁止包含协议、域名或用户信息")
	}
	return pathPart, rawQuery, nil
}

// MatchAllowedPathPrefixes checks whether finalPath falls within at least one allowed prefix on segment boundaries.
func MatchAllowedPathPrefixes(finalPath string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, raw := range prefixes {
		p := strings.TrimRight(strings.TrimSpace(raw), "/")
		if p == "" {
			return true
		}
		if finalPath == p || strings.HasPrefix(finalPath, p+"/") {
			return true
		}
	}
	return false
}

// ValidateCallerHeader rejects credentials, hop-by-hop headers, origin/proxy overrides, and CRLF.
func ValidateCallerHeader(name, value string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("请求头名称不能为空")
	}
	if hasASCIIControl(trimmed) || hasASCIIControl(value) {
		return fmt.Errorf("请求头 %q 包含非法换行或控制字符", trimmed)
	}
	if strings.ContainsAny(trimmed, " \t:") {
		return fmt.Errorf("请求头名称 %q 格式不正确", trimmed)
	}
	low := strings.ToLower(trimmed)
	if credential.IsCredHeader(low) {
		return fmt.Errorf("不允许手动传入敏感凭证请求头 %q（由登录中心自动管理）", trimmed)
	}
	if credential.ShouldDropHeader(low) {
		return fmt.Errorf("不允许手动传入受控请求头 %q", trimmed)
	}
	if forbiddenCallerHeaders[low] {
		return fmt.Errorf("不允许手动覆盖请求头 %q", trimmed)
	}
	return nil
}

// FilterSafeResponseHeaders strips credential/sensitive headers and scrubs remaining values.
func FilterSafeResponseHeaders(raw map[string]string, scrub func(string) string) map[string]string {
	out := map[string]string{}
	if len(raw) == 0 {
		return out
	}
	for k, v := range raw {
		low := strings.ToLower(strings.TrimSpace(k))
		if low == "" || blockedRespHeaders[low] {
			continue
		}
		if !safeTraceHeaderAllow[low] && (credential.IsCredHeader(low) || IsSensitiveKey(low)) {
			continue
		}
		if scrub != nil {
			v = scrub(v)
		}
		out[k] = v
	}
	return out
}

func extractTraceRPC(headers map[string]string, body string) (traceID, rpcID string) {
	for _, k := range traceRespHeaderOrder {
		if v := strings.TrimSpace(HeaderGet(headers, k)); v != "" {
			traceID = v
			break
		}
	}
	for _, k := range rpcRespHeaderOrder {
		if v := strings.TrimSpace(HeaderGet(headers, k)); v != "" {
			rpcID = v
			break
		}
	}
	if traceID != "" && rpcID != "" {
		return traceID, rpcID
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&obj) == nil && obj != nil {
			if traceID == "" {
				for _, k := range traceBodyKeys {
					if s := strings.TrimSpace(scalarToString(obj[k])); s != "" {
						traceID = s
						break
					}
				}
			}
			if rpcID == "" {
				for _, k := range rpcBodyKeys {
					if s := strings.TrimSpace(scalarToString(obj[k])); s != "" {
						rpcID = s
						break
					}
				}
			}
		}
	}
	return traceID, rpcID
}

func scalarToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case float64, int, int64, bool:
		return fmt.Sprint(x)
	default:
		return ""
	}
}

func (a *Engine) genericHTTPInputSchema(t *Tool) map[string]any {
	cfg := t.Config.GenericHTTP
	if cfg == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	props := map[string]any{}
	req := []string{"uri"}

	envSet := map[string]bool{}
	var envEnum []string
	var envDescParts []string
	var svcDescParts []string
	var singleSvc *EnvService
	anyEnvRequired := false

	for _, name := range cfg.AllowedServices {
		sv := a.lookupEnvService(name)
		if sv == nil {
			svcDescParts = append(svcDescParts, name)
			continue
		}
		if len(cfg.AllowedServices) == 1 {
			singleSvc = sv
		}
		if sv.Description != "" {
			svcDescParts = append(svcDescParts, name+"（"+sv.Description+"）")
		} else {
			svcDescParts = append(svcDescParts, name)
		}
		if sv.EnvRequired {
			anyEnvRequired = true
		}
		var allowedLabels []string
		for _, e := range sv.Envs {
			if ok, _ := cfg.EnvAllowed(e); !ok {
				continue
			}
			if !envSet[e.Key] {
				envSet[e.Key] = true
				envEnum = append(envEnum, e.Key)
			}
			if e.Label != "" && e.Label != e.Key {
				allowedLabels = append(allowedLabels, e.Key+"（"+e.Label+"）")
			} else {
				allowedLabels = append(allowedLabels, e.Key)
			}
		}
		if len(allowedLabels) > 0 {
			envDescParts = append(envDescParts, name+": "+strings.Join(allowedLabels, "、"))
		}
	}

	if len(cfg.AllowedServices) > 1 {
		prop := map[string]any{
			"type":        "string",
			"enum":        append([]string(nil), cfg.AllowedServices...),
			"description": "目标服务：" + strings.Join(svcDescParts, "；"),
		}
		if cfg.DefaultService != "" {
			prop["default"] = cfg.DefaultService
		} else {
			req = append(req, "service")
		}
		props["service"] = prop
	}

	envDesc := "目标环境标识"
	if len(envDescParts) > 0 {
		envDesc += "（" + strings.Join(envDescParts, "；") + "）"
	}
	if !cfg.AllowProd {
		envDesc += "；已禁止访问生产环境"
	}
	envProp := map[string]any{"type": "string", "description": envDesc}
	if len(envEnum) > 0 {
		envProp["enum"] = envEnum
	}
	if singleSvc != nil && !singleSvc.EnvRequired {
		if def := singleSvc.EffectiveDefaultEnv(); def != "" {
			if entry, ok := singleSvc.LookupEnv(def); ok {
				if allowed, _ := cfg.EnvAllowed(entry); allowed {
					envProp["default"] = entry.Key
				}
			}
		}
	}
	if anyEnvRequired && singleSvc != nil {
		req = append(req, "env")
	} else if _, hasDef := envProp["default"]; !hasDef && anyEnvRequired {
		req = append(req, "env")
	}
	props["env"] = envProp

	methods := cfg.EffectiveAllowedMethods()
	defMethod := methods[0]
	for _, m := range methods {
		if m == "GET" {
			defMethod = "GET"
			break
		}
	}
	props["method"] = map[string]any{
		"type":        "string",
		"enum":        methods,
		"default":     defMethod,
		"description": "HTTP 请求方法",
	}

	uriDesc := "相对 URI，必须以单个 / 开头，可自带 ?query，如 /socinsweb/tms/list?customerId=123"
	if len(cfg.AllowedPathPrefixes) > 0 {
		uriDesc += "（仅允许路径前缀：" + strings.Join(cfg.AllowedPathPrefixes, "、") + "）"
	}
	props["uri"] = map[string]any{
		"type":        "string",
		"description": uriDesc,
	}
	props["query"] = map[string]any{
		"type":                 "object",
		"additionalProperties": true,
		"description":          "额外查询参数（可选，会与 uri 中已有的 query 合并编码）",
	}
	props["body"] = map[string]any{
		"type":        "string",
		"description": "请求体（可选，POST/PUT/PATCH/DELETE 使用；JSON 对象/数组请传 JSON 字符串或直接传对象/数组；GET/HEAD 不可传非空 body）",
	}
	props["headers"] = map[string]any{
		"type":                 "object",
		"additionalProperties": map[string]any{"type": "string"},
		"description":          "附加非敏感请求头（可选；禁止覆盖 Cookie/Authorization/xsrf-token/Origin/Referer/Host 等受控头）",
	}
	props["timeout_ms"] = map[string]any{
		"type":        "integer",
		"minimum":     GenericHTTPTimeoutMinMS,
		"maximum":     cfg.EffectiveMaxTimeoutMS(),
		"default":     cfg.EffectiveDefaultTimeoutMS(),
		"description": fmt.Sprintf("单次请求超时毫秒数（%d–%d）", GenericHTTPTimeoutMinMS, cfg.EffectiveMaxTimeoutMS()),
	}
	return map[string]any{
		"type":       "object",
		"properties": props,
		"required":   req,
	}
}

func (a *Engine) genericHTTPApprovalParams(t *Tool, args map[string]any, secrets []string) []domain.Param {
	cfg := t.Config.GenericHTTP
	if cfg == nil {
		return nil
	}
	out := []domain.Param{}
	if len(cfg.AllowedServices) > 1 {
		out = append(out, domain.Param{
			Name:        "service",
			Type:        "string",
			Required:    cfg.DefaultService == "",
			Default:     a.ScrubApprovalText(cfg.DefaultService, secrets),
			Description: a.ScrubApprovalText("目标服务："+strings.Join(cfg.AllowedServices, " / "), secrets),
		})
	}
	out = append(out,
		domain.Param{Name: "env", Type: "string", Description: "目标环境标识"},
		domain.Param{Name: "method", Type: "string", Default: cfg.EffectiveAllowedMethods()[0], Description: "HTTP 方法"},
		domain.Param{Name: "uri", Type: "string", Required: true, Description: "相对 URI"},
		domain.Param{Name: "query", Type: "string", Description: "查询参数（JSON 对象）"},
		domain.Param{Name: "body", Type: "string", Description: "请求体"},
		domain.Param{Name: "headers", Type: "string", Description: "附加非敏感请求头（JSON 对象）"},
		domain.Param{Name: "timeout_ms", Type: "integer", Description: "超时毫秒数"},
	)
	return out
}

func (a *Engine) lookupEnvService(name string) *EnvService {
	if a == nil || a.envService == nil {
		return nil
	}
	return a.envService(strings.TrimSpace(name))
}

func parseObjectArg(v any, field string) (map[string]any, error) {
	if v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case map[string]any:
		return x, nil
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil, nil
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil || m == nil {
			return nil, fmt.Errorf("%s 必须是 JSON 对象", field)
		}
		return m, nil
	default:
		return nil, fmt.Errorf("%s 必须是 JSON 对象", field)
	}
}

func encodeGenericBody(v any) (body string, isJSON bool, err error) {
	if v == nil {
		return "", false, nil
	}
	switch x := v.(type) {
	case string:
		trimmed := strings.TrimSpace(x)
		if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
			return x, true, nil
		}
		return x, false, nil
	case json.RawMessage:
		s := string(x)
		trimmed := strings.TrimSpace(s)
		return s, (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid(x), nil
	case map[string]any, []any:
		return string(CompactJSON(x)), true, nil
	default:
		return domain.ArgumentText(v), false, nil
	}
}

func mergeQueryStrings(rawQuery string, extra map[string]any) (string, error) {
	if len(extra) == 0 {
		return rawQuery, nil
	}
	values := url.Values{}
	if rawQuery != "" {
		parsed, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", fmt.Errorf("uri 中的 query 参数格式不正确：%w", err)
		}
		values = parsed
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if hasASCIIControl(k) {
			return "", fmt.Errorf("query 参数名 %q 包含控制字符", k)
		}
		v := extra[k]
		if v == nil {
			continue
		}
		switch x := v.(type) {
		case []any:
			values.Del(k)
			for _, item := range x {
				if item == nil {
					continue
				}
				sv := domain.ArgumentText(item)
				if hasASCIIControl(sv) {
					return "", fmt.Errorf("query 参数 %q 包含控制字符", k)
				}
				values.Add(k, sv)
			}
		default:
			sv := domain.ArgumentText(v)
			if hasASCIIControl(sv) {
				return "", fmt.Errorf("query 参数 %q 包含控制字符", k)
			}
			values.Set(k, sv)
		}
	}
	return values.Encode(), nil
}

func parseTimeoutMS(v any, cfg *GenericHTTPConfig) int {
	maxMS := cfg.EffectiveMaxTimeoutMS()
	defMS := cfg.EffectiveDefaultTimeoutMS()
	if v == nil {
		return defMS
	}
	var ms int
	switch x := v.(type) {
	case float64:
		ms = int(x)
	case int:
		ms = x
	case int64:
		ms = int(x)
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			return defMS
		}
		ms = int(n)
	case string:
		var parsed json.Number = json.Number(strings.TrimSpace(x))
		if parsed == "" {
			return defMS
		}
		n, err := parsed.Int64()
		if err != nil {
			return defMS
		}
		ms = int(n)
	default:
		return defMS
	}
	if ms < GenericHTTPTimeoutMinMS {
		return GenericHTTPTimeoutMinMS
	}
	if ms > maxMS {
		return maxMS
	}
	return ms
}

func (a *Engine) prepareGenericHTTP(t *Tool, args map[string]any) (*PreparedCall, error) {
	cfg := t.Config.GenericHTTP
	if cfg == nil {
		return nil, errors.New("通用 HTTP 工具缺少 generic_http 策略配置")
	}
	if err := ValidateGenericHTTPConfig(cfg); err != nil {
		return nil, err
	}
	if err := ValidateGenericHTTPApproval(t); err != nil {
		return nil, err
	}
	secrets := a.ApprovalSecretValues(t, nil)

	rawService := strings.TrimSpace(domain.ArgumentText(args["service"]))
	if rawService == "" {
		if cfg.DefaultService != "" {
			rawService = cfg.DefaultService
		} else if len(cfg.AllowedServices) == 1 {
			rawService = cfg.AllowedServices[0]
		} else {
			return nil, fmt.Errorf("缺少参数 service（可选：%s）", strings.Join(cfg.AllowedServices, "、"))
		}
	}
	serviceAllowed := false
	for _, s := range cfg.AllowedServices {
		if s == rawService {
			serviceAllowed = true
			break
		}
	}
	if !serviceAllowed {
		return nil, fmt.Errorf("不允许访问服务 %q（当前工具仅允许：%s）", rawService, strings.Join(cfg.AllowedServices, "、"))
	}
	svc := a.lookupEnvService(rawService)
	if svc == nil || len(svc.Envs) == 0 {
		return nil, fmt.Errorf("服务环境「%s」不存在或未配置任何环境", rawService)
	}

	rawEnv := strings.TrimSpace(domain.ArgumentText(args["env"]))
	if rawEnv == "" {
		if svc.EnvRequired {
			return nil, fmt.Errorf("缺少必需的环境参数 env（服务「%s」）", svc.Name)
		}
		rawEnv = svc.EffectiveDefaultEnv()
	}
	entry, ok := svc.LookupEnv(rawEnv)
	if !ok {
		return nil, fmt.Errorf("未知环境 %q（服务「%s」未配置该环境）", rawEnv, svc.Name)
	}
	if allowed, reason := cfg.EnvAllowed(entry); !allowed {
		return nil, errors.New(reason)
	}

	allowedMethods := cfg.EffectiveAllowedMethods()
	rawMethod := strings.ToUpper(strings.TrimSpace(domain.ArgumentText(args["method"])))
	if rawMethod == "" {
		rawMethod = allowedMethods[0]
		for _, m := range allowedMethods {
			if m == "GET" {
				rawMethod = "GET"
				break
			}
		}
	}
	methodOK := false
	for _, m := range allowedMethods {
		if m == rawMethod {
			methodOK = true
			break
		}
	}
	if !methodOK {
		return nil, fmt.Errorf("不允许使用 HTTP 方法 %q（当前工具仅允许：%s）", rawMethod, strings.Join(allowedMethods, "、"))
	}

	rawURI := domain.ArgumentText(args["uri"])
	pathPart, rawQuery, err := ValidateRelativeURI(rawURI)
	if err != nil {
		return nil, err
	}
	extraQuery, err := parseObjectArg(args["query"], "query")
	if err != nil {
		return nil, err
	}
	mergedQuery, err := mergeQueryStrings(rawQuery, extraQuery)
	if err != nil {
		return nil, err
	}
	relWithQuery := pathPart
	if mergedQuery != "" {
		relWithQuery += "?" + mergedQuery
	}

	baseURL := AdaptBaseURLScheme(entry.BaseURL, false)
	finalURL := joinBaseAndSuffix(baseURL, relWithQuery)
	finalParsed, perr := url.Parse(finalURL)
	if perr != nil || finalParsed.Hostname() == "" || finalParsed.User != nil {
		return nil, errors.New("拼接后的目标地址无效")
	}
	if credential.Origin(finalURL) != credential.Origin(baseURL) {
		return nil, errors.New("目标地址 origin 与服务环境配置不一致，已拦截")
	}
	if !MatchAllowedPathPrefixes(finalParsed.Path, cfg.AllowedPathPrefixes) {
		return nil, fmt.Errorf("请求路径 %q 不在允许的前缀白名单内（允许：%s）", finalParsed.Path, strings.Join(cfg.AllowedPathPrefixes, "、"))
	}

	body, bodyIsJSON, err := encodeGenericBody(args["body"])
	if err != nil {
		return nil, err
	}
	if (rawMethod == "GET" || rawMethod == "HEAD") && strings.TrimSpace(body) != "" {
		return nil, fmt.Errorf("%s 请求不支持非空 body", rawMethod)
	}

	callerHeadersObj, err := parseObjectArg(args["headers"], "headers")
	if err != nil {
		return nil, err
	}
	callerHeaders := map[string]string{}
	for k, v := range callerHeadersObj {
		sv := domain.ArgumentText(v)
		if err := ValidateCallerHeader(k, sv); err != nil {
			return nil, err
		}
		callerHeaders[strings.TrimSpace(k)] = sv
	}

	timeoutMS := parseTimeoutMS(args["timeout_ms"], cfg)

	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	d := &deferredCredentials{prefix: "A2M" + hex.EncodeToString(random[:]) + "REF", deferName: credential.IsRefName}
	execHeaders := map[string]string{}
	hKeys := make([]string, 0, len(t.Headers))
	for k := range t.Headers {
		hKeys = append(hKeys, k)
	}
	sort.Strings(hKeys)
	for _, k := range hKeys {
		v := t.Headers[k]
		execHeaders[k] = placeholderRe.ReplaceAllStringFunc(v, func(m string) string {
			return domain.ArgumentText(renderValue(nil, placeholderRe.FindStringSubmatch(m)[1], d, credentialEncoding{}))
		})
	}
	targetOrigin := credential.Origin(finalURL)
	if cfg.AutoOriginEnabled() && rawMethod != "GET" && rawMethod != "HEAD" && !mapHasHeaderCI(execHeaders, "Origin") {
		execHeaders["Origin"] = targetOrigin
	}
	if cfg.AutoReferer && !mapHasHeaderCI(execHeaders, "Referer") {
		execHeaders["Referer"] = targetOrigin + "/"
	}
	// Caller headers override default headers only when allowed (already validated above).
	cKeys := make([]string, 0, len(callerHeaders))
	for k := range callerHeaders {
		cKeys = append(cKeys, k)
	}
	sort.Strings(cKeys)
	for _, k := range cKeys {
		mapDeleteHeaderCI(execHeaders, k)
		execHeaders[k] = callerHeaders[k]
	}
	if bodyIsJSON && !mapHasHeaderCI(execHeaders, "Content-Type") {
		execHeaders["Content-Type"] = "application/json;charset=UTF-8"
	}

	credHeaders := append([]string(nil), t.CredHeaders...)
	if cfg.AutoCSRFEnabled() {
		for _, ch := range cfg.EffectiveCSRFHeaders() {
			exists := false
			for _, cur := range credHeaders {
				if strings.EqualFold(cur, ch) {
					exists = true
					break
				}
			}
			if !exists {
				credHeaders = append(credHeaders, ch)
			}
		}
	}

	p := &PreparedCall{
		request: domain.RequestPreview{
			Method:  rawMethod,
			URL:     finalURL,
			Headers: execHeaders,
			Body:    body,
		},
		subs:         d.subs,
		credHeaders:  credHeaders,
		secretValues: secrets,
		presentCfg:   presentationFields(t.Config),
		genericHTTP:  true,
		timeoutMS:    timeoutMS,
		genericMeta: &genericHTTPMeta{
			Service: svc.Name,
			Env:     entry.Key,
			URI:     relWithQuery,
		},
	}
	p.PreviewHash = p.fingerprint()

	display := &deferredCredentials{prefix: d.prefix, preview: true, deferName: credential.IsRefName}
	prevHeaders := make(map[string]string, len(execHeaders))
	for _, k := range hKeys {
		if _, kept := execHeaders[k]; !kept {
			continue
		}
		v := t.Headers[k]
		prevHeaders[k] = placeholderRe.ReplaceAllStringFunc(v, func(m string) string {
			return domain.ArgumentText(renderValue(nil, placeholderRe.FindStringSubmatch(m)[1], display, credentialEncoding{}))
		})
	}
	for k, v := range execHeaders {
		if !mapHasHeaderCI(prevHeaders, k) {
			prevHeaders[k] = v
		}
	}
	pairs := []string{}
	for _, sub := range display.subs {
		pairs = append(pairs, sub.token, "{{"+sub.ref+"}}")
	}
	replacer := strings.NewReplacer(pairs...)
	p.Preview = replaceRequest(domain.RequestPreview{
		Method:  rawMethod,
		URL:     finalURL,
		Headers: prevHeaders,
		Body:    body,
	}, replacer.Replace)
	p.Preview = a.ScrubApprovalPreview(p.Preview, p.secretValues)
	return p, nil
}

// GenericHTTPInfo returns non-secret routing metadata for audit logs.
func (p *PreparedCall) GenericHTTPInfo() (service, env, method, uri string, ok bool) {
	if p == nil || !p.genericHTTP || p.genericMeta == nil {
		return "", "", "", "", false
	}
	return p.genericMeta.Service, p.genericMeta.Env, p.request.Method, p.genericMeta.URI, true
}

// GenericHTTPBlockedSummary extracts safe routing fields from raw args when Prepare fails.
func GenericHTTPBlockedSummary(t *Tool, args map[string]any) (service, env, method, uri string) {
	if args != nil {
		service = strings.TrimSpace(domain.ArgumentText(args["service"]))
		env = strings.TrimSpace(domain.ArgumentText(args["env"]))
		method = strings.ToUpper(strings.TrimSpace(domain.ArgumentText(args["method"])))
		uri = strings.TrimSpace(domain.ArgumentText(args["uri"]))
	}
	if service == "" && t != nil && t.Config.GenericHTTP != nil {
		if t.Config.GenericHTTP.DefaultService != "" {
			service = t.Config.GenericHTTP.DefaultService
		} else if len(t.Config.GenericHTTP.AllowedServices) == 1 {
			service = t.Config.GenericHTTP.AllowedServices[0]
		}
	}
	if method == "" && t != nil && t.Config.GenericHTTP != nil {
		ms := t.Config.GenericHTTP.EffectiveAllowedMethods()
		if len(ms) > 0 {
			method = ms[0]
		}
	}
	return service, env, method, uri
}

func (a *Engine) presentGenericHTTP(p *PreparedCall, res *CallResult, secrets []string, snapshot, auditBody *string) {
	scrub := func(s string) string { return a.ScrubApprovalText(s, secrets) }
	rawBody := res.Body
	readLimited := res.Truncated

	traceID, rpcID := extractTraceRPC(res.Headers, rawBody)
	if traceID != "" {
		traceID = scrub(traceID)
	}
	if rpcID != "" {
		rpcID = scrub(rpcID)
	}
	safeHeaders := FilterSafeResponseHeaders(res.Headers, scrub)
	res.Headers = safeHeaders
	res.TraceID = traceID
	res.RPCID = rpcID

	service, env, uri := "", "", ""
	if p.genericMeta != nil {
		service, env, uri = p.genericMeta.Service, p.genericMeta.Env, p.genericMeta.URI
	}
	uri = scrub(uri)
	errText := scrub(res.Error)

	type envelope struct {
		OK               bool              `json:"ok"`
		Status           int               `json:"status"`
		Service          string            `json:"service,omitempty"`
		Env              string            `json:"env,omitempty"`
		Method           string            `json:"method"`
		URI              string            `json:"uri"`
		DurationMs       int64             `json:"duration_ms"`
		Relogged         bool              `json:"relogged,omitempty"`
		TraceID          string            `json:"traceId,omitempty"`
		RPCID            string            `json:"rpcId,omitempty"`
		ResponseHeaders  map[string]string `json:"response_headers"`
		Body             any               `json:"body"`
		Truncated        bool              `json:"truncated"`
		TruncationReason string            `json:"truncation_reason,omitempty"`
		OmittedPaths     []string          `json:"omitted_paths,omitempty"`
		MoreOmittedPaths bool              `json:"more_omitted_paths,omitempty"`
		Error            string            `json:"error,omitempty"`
	}

	envl := envelope{
		OK:              res.Error == "" && res.Status >= 200 && res.Status < 400,
		Status:          res.Status,
		Service:         service,
		Env:             env,
		Method:          res.Method,
		URI:             uri,
		DurationMs:      res.DurationMs,
		Relogged:        res.Relogged,
		TraceID:         traceID,
		RPCID:           rpcID,
		ResponseHeaders: safeHeaders,
		Truncated:       readLimited,
		Error:           errText,
	}

	encodeEnv := func(e envelope) ([]byte, error) {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		err := enc.Encode(e)
		return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), err
	}

	// Measure base envelope overhead with null body so the total fits MaxHTTPBytes.
	envl.Body = nil
	baseBytes, _ := encodeEnv(envl)
	budget := MaxResult - len(baseBytes) - 256
	if budget < 1024 {
		budget = 1024
	}

	if res.Error != "" && rawBody == "" {
		envl.Body = nil
	} else {
		var scrubbedBody string
		bodyTooLargeToScrub := len(rawBody) > vault.MaxResultSnapshotBytes
		if bodyTooLargeToScrub {
			scrubbedBody = ""
			envl.Truncated = true
			envl.TruncationReason = "response_body_limit"
			envl.Body = nil
		} else {
			scrubbedBody = vault.ScrubResultSnapshot(rawBody, a.vault, secrets)
			trimmed := strings.TrimSpace(strings.TrimPrefix(scrubbedBody, "\ufeff"))
			if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
				fitted, truncated, reason, omitted, more := result.LimitJSON(trimmed, budget)
				if reason == "invalid_json" {
					envl.Body = truncateUTF8(scrubbedBody, budget)
					if len(envl.Body.(string)) < len(scrubbedBody) {
						envl.Truncated = true
						envl.TruncationReason = "output_limit"
					}
				} else {
					envl.Body = fitted
					if truncated || readLimited {
						envl.Truncated = true
						if readLimited {
							envl.TruncationReason = "response_body_limit"
						} else {
							envl.TruncationReason = reason
						}
						for _, op := range omitted {
							envl.OmittedPaths = append(envl.OmittedPaths, scrub(op))
						}
						envl.MoreOmittedPaths = more
					}
					if truncated && !readLimited && snapshot != nil && res.Error == "" && utf8.ValidString(trimmed) && len(trimmed) <= vault.MaxResultSnapshotBytes {
						*snapshot = trimmed
					}
				}
			} else {
				if readLimited && len(trimmed) == 0 {
					envl.Body = nil
					envl.TruncationReason = "response_body_limit"
				} else {
					outText := truncateUTF8(scrubbedBody, budget)
					if len(outText) < len(scrubbedBody) {
						envl.Truncated = true
						envl.TruncationReason = "output_limit"
					} else if readLimited {
						envl.TruncationReason = "response_body_limit"
					}
					envl.Body = outText
				}
			}
		}
	}

	encoded, err := encodeEnv(envl)
	if err != nil || len(encoded) > MaxResult {
		envl.Body = nil
		envl.OmittedPaths = nil
		envl.MoreOmittedPaths = false
		envl.Truncated = true
		envl.TruncationReason = "output_limit"
		encoded, _ = encodeEnv(envl)
		if len(encoded) > MaxResult {
			envl.ResponseHeaders = map[string]string{}
			encoded, _ = encodeEnv(envl)
		}
	}
	res.Body = string(encoded)
	res.JSONEnvelope = true
	res.Truncated = envl.Truncated
	res.ReqBody = scrub(res.ReqBody)
	res.URL = scrub(res.URL)
	res.Error = errText
	if auditBody != nil {
		*auditBody = res.Body
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func mapHasHeaderCI(h map[string]string, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func mapDeleteHeaderCI(h map[string]string, name string) {
	for k := range h {
		if strings.EqualFold(k, name) {
			delete(h, k)
		}
	}
}
