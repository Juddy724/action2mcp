package execution

import (
	"action2mcp/internal/credential"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const DefaultEnvParamName = "env"

var envKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// EnvEntry maps one logical environment key (e.g. dev, test, prod) to its base URL.
type EnvEntry struct {
	Key     string `json:"key"`
	Label   string `json:"label,omitempty"`
	BaseURL string `json:"base_url"`
}

// EnvService defines a named multi-environment target mapping shared by tools of a service.
type EnvService struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	DefaultEnv  string     `json:"default_env,omitempty"`
	EnvRequired bool       `json:"env_required,omitempty"`
	Envs        []EnvEntry `json:"envs"`
	CreatedAt   string     `json:"created_at,omitempty"`
	UpdatedAt   string     `json:"updated_at,omitempty"`
}

// SiteTarget is a request destination for one selectable environment, or for a fixed URL.
type SiteTarget struct {
	URL     string
	Env     string
	Service string
}

// TargetsForSite follows the same URL rewrite as execution. A bound tool can
// only reach its configured environments, even if it was recorded elsewhere.
func (t *Tool) TargetsForSite(origin string, service *EnvService) []SiteTarget {
	if IsFlowMethod(t.Method) || IsGenericHTTPMethod(t.Method) {
		return nil
	}
	if strings.TrimSpace(t.Config.EnvService) == "" {
		if credential.Origin(t.URL) == origin {
			return []SiteTarget{{URL: t.URL}}
		}
		return nil
	}
	if service == nil {
		return nil
	}
	var targets []SiteTarget
	for _, env := range service.Envs {
		if credential.Origin(env.BaseURL) != origin {
			continue
		}
		target, _, _, err := RewriteToolURL(t.URL, IsWSMethod(t.Method), service, env)
		if err == nil {
			targets = append(targets, SiteTarget{URL: target, Env: env.Key, Service: service.Name})
		}
	}
	return targets
}

// TargetsForSiteMap returns every reachable target on origin for a tool,
// supporting both single env_service bindings and generic HTTP allowed_services
// (excluding environments blocked by the generic HTTP policy).
func (t *Tool) TargetsForSiteMap(origin string, services map[string]*EnvService) []SiteTarget {
	if t == nil || IsFlowMethod(t.Method) {
		return nil
	}
	if IsGenericHTTPMethod(t.Method) {
		cfg := t.Config.GenericHTTP
		if cfg == nil {
			return nil
		}
		var targets []SiteTarget
		seen := map[string]bool{}
		for _, rawName := range cfg.AllowedServices {
			name := strings.TrimSpace(rawName)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			sv := services[name]
			if sv == nil {
				continue
			}
			for _, env := range sv.Envs {
				if ok, _ := cfg.EnvAllowed(env); !ok {
					continue
				}
				if credential.Origin(env.BaseURL) != origin {
					continue
				}
				targets = append(targets, SiteTarget{
					URL:     AdaptBaseURLScheme(env.BaseURL, false),
					Env:     env.Key,
					Service: sv.Name,
				})
			}
		}
		return targets
	}
	return t.TargetsForSite(origin, services[strings.TrimSpace(t.Config.EnvService)])
}

// NormalizeBaseURL validates and normalizes an explicit http(s) or ws(s) base URL
// (supporting IP, non-default ports and optional path prefix without query/fragment).
func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("基础地址不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("基础地址格式不正确：%w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return "", errors.New("基础地址必须明确以 http://、https://、ws:// 或 wss:// 开头")
	}
	if u.User != nil {
		return "", errors.New("基础地址不能包含用户名或密码")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("基础地址缺少域名或 IP")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("基础地址不能包含 ? 查询参数或 # 锚点")
	}
	port := u.Port()
	if ((scheme == "http" || scheme == "ws") && port == "80") || ((scheme == "https" || scheme == "wss") && port == "443") {
		port = ""
	}
	authority := host
	if port != "" {
		if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
			authority = net.JoinHostPort(host, port)
		} else {
			authority = host + ":" + port
		}
	} else if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	prefixPath := strings.TrimRight(u.Path, "/")
	return scheme + "://" + authority + prefixPath, nil
}

// Normalize validates and normalizes an EnvService definition.
func (s *EnvService) Normalize() error {
	if s == nil {
		return errors.New("服务环境配置不能为空")
	}
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		return errors.New("服务名称不能为空")
	}
	if utf8.RuneCountInString(s.Name) > 64 {
		return errors.New("服务名称不能超过 64 个字符")
	}
	s.Description = strings.TrimSpace(s.Description)
	if len(s.Envs) == 0 {
		return errors.New("至少需要配置一个环境")
	}
	seen := make(map[string]bool, len(s.Envs))
	norm := make([]EnvEntry, 0, len(s.Envs))
	for _, e := range s.Envs {
		e.Key = strings.TrimSpace(e.Key)
		if !envKeyRe.MatchString(e.Key) {
			return fmt.Errorf("环境标识 %q 只能包含英文字母、数字、下划线和短横线（1–32 位）", e.Key)
		}
		lk := strings.ToLower(e.Key)
		if seen[lk] {
			return fmt.Errorf("环境标识 %q 重复", e.Key)
		}
		seen[lk] = true
		e.Label = strings.TrimSpace(e.Label)
		base, err := NormalizeBaseURL(e.BaseURL)
		if err != nil {
			return fmt.Errorf("环境 %s：%w", e.Key, err)
		}
		e.BaseURL = base
		norm = append(norm, e)
	}
	s.Envs = norm
	s.DefaultEnv = strings.TrimSpace(s.DefaultEnv)
	if s.DefaultEnv != "" {
		matched, ok := s.LookupEnv(s.DefaultEnv)
		if !ok {
			return fmt.Errorf("默认环境 %q 不在环境列表中", s.DefaultEnv)
		}
		s.DefaultEnv = matched.Key
	} else if !s.EnvRequired {
		s.DefaultEnv = s.Envs[0].Key
	}
	return nil
}

// EffectiveDefaultEnv returns the configured default environment key, falling
// back to the first entry when EnvRequired is false.
func (s *EnvService) EffectiveDefaultEnv() string {
	if s == nil || len(s.Envs) == 0 {
		return ""
	}
	if e, ok := s.LookupEnv(s.DefaultEnv); ok {
		return e.Key
	}
	if s.EnvRequired {
		return ""
	}
	return s.Envs[0].Key
}

// LookupEnv resolves an environment entry by key (exact match first, then case-insensitive).
func (s *EnvService) LookupEnv(key string) (EnvEntry, bool) {
	if s == nil {
		return EnvEntry{}, false
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return EnvEntry{}, false
	}
	for _, e := range s.Envs {
		if e.Key == key {
			return e, true
		}
	}
	for _, e := range s.Envs {
		if strings.EqualFold(e.Key, key) {
			return e, true
		}
	}
	return EnvEntry{}, false
}

// EnvKeySummary returns a human-readable list of available environment keys.
func (s *EnvService) EnvKeySummary() string {
	if s == nil || len(s.Envs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(s.Envs))
	for _, e := range s.Envs {
		keys = append(keys, e.Key)
	}
	return strings.Join(keys, "、")
}

// EffectiveEnvParam returns the AI-facing environment parameter name for a tool.
func (t *Tool) EffectiveEnvParam() string {
	if t != nil {
		if p := strings.TrimSpace(t.Config.EnvParam); p != "" {
			return p
		}
	}
	return DefaultEnvParamName
}

// AdaptBaseURLScheme maps http(s) <-> ws(s) to match the target tool transport.
func AdaptBaseURLScheme(baseURL string, isWS bool) string {
	idx := strings.Index(baseURL, "://")
	if idx < 0 {
		return baseURL
	}
	scheme := strings.ToLower(baseURL[:idx])
	rest := baseURL[idx+3:]
	if isWS {
		switch scheme {
		case "http":
			scheme = "ws"
		case "https":
			scheme = "wss"
		}
	} else {
		switch scheme {
		case "ws":
			scheme = "http"
		case "wss":
			scheme = "https"
		}
	}
	return scheme + "://" + rest
}

// splitURLPrefix extracts scheme, canonical origin, and path/query/fragment tail
// without failing on template placeholders such as {{id}} in the tail.
func splitURLPrefix(raw string) (scheme, origin, tail string, ok bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.Index(raw, "://")
	if idx <= 0 {
		return "", "", "", false
	}
	scheme = strings.ToLower(raw[:idx])
	rest := raw[idx+3:]
	end := strings.IndexAny(rest, "/?#")
	var authority string
	if end < 0 {
		authority = rest
		tail = ""
	} else {
		authority = rest[:end]
		tail = rest[end:]
	}
	origin = credential.Origin(scheme + "://" + authority)
	if origin == "" {
		return "", "", "", false
	}
	return scheme, origin, tail, true
}

func matchPrefixPathBoundary(tail, prefixPath string) bool {
	if prefixPath == "" {
		return true
	}
	if tail == prefixPath {
		return true
	}
	if !strings.HasPrefix(tail, prefixPath) {
		return false
	}
	next := tail[len(prefixPath)]
	return next == '/' || next == '?' || next == '#'
}

func joinBaseAndSuffix(targetBase, suffix string) string {
	_, _, baseTail, _ := splitURLPrefix(targetBase)
	base := strings.TrimRight(targetBase, "/")
	if suffix == "" {
		if baseTail == "" {
			return base + "/"
		}
		return base
	}
	if strings.HasPrefix(suffix, "?") || strings.HasPrefix(suffix, "#") {
		if baseTail == "" {
			return base + "/" + suffix
		}
		return base + suffix
	}
	if strings.HasPrefix(suffix, "/") {
		return base + suffix
	}
	return base + "/" + suffix
}

// RewriteToolURL replaces toolURL's base prefix with the target environment base URL,
// picking the longest matching prefix from svc.Envs and falling back to stripping origin.
func RewriteToolURL(toolURL string, isWS bool, svc *EnvService, target EnvEntry) (newURL, oldOrigin, newOrigin string, err error) {
	_, toolOrigin, tail, ok := splitURLPrefix(toolURL)
	if !ok {
		return "", "", "", errors.New("工具地址缺少有效的协议和域名，无法按服务环境替换")
	}
	targetBase := AdaptBaseURLScheme(target.BaseURL, isWS)
	_, newOrigin, _, ok = splitURLPrefix(targetBase)
	if !ok {
		return "", "", "", fmt.Errorf("目标环境 %s 的基础地址格式不正确", target.Key)
	}
	oldOrigin = credential.Origin(toolURL)

	bestLen := -1
	if svc != nil {
		for _, e := range svc.Envs {
			adapted := AdaptBaseURLScheme(e.BaseURL, isWS)
			_, candOrigin, candPrefixPath, cok := splitURLPrefix(adapted)
			if !cok || candOrigin != toolOrigin {
				continue
			}
			if matchPrefixPathBoundary(tail, candPrefixPath) && len(candPrefixPath) > bestLen {
				bestLen = len(candPrefixPath)
			}
		}
	}
	suffix := tail
	if bestLen > 0 {
		suffix = tail[bestLen:]
	}
	return joinBaseAndSuffix(targetBase, suffix), oldOrigin, newOrigin, nil
}

// RewriteOriginRefererHeaders updates recorded Origin and Referer headers whose origin
// matches the source environment so cross-environment requests do not carry stale origins.
func RewriteOriginRefererHeaders(headers map[string]string, svc *EnvService, oldOrigin, newOrigin string, target EnvEntry) {
	if len(headers) == 0 || newOrigin == "" {
		return
	}
	sourceOrigins := map[string]bool{}
	if o := credential.Origin(oldOrigin); o != "" {
		sourceOrigins[o] = true
	}
	if svc != nil {
		for _, e := range svc.Envs {
			if o := credential.Origin(e.BaseURL); o != "" {
				sourceOrigins[o] = true
			}
		}
	}
	if len(sourceOrigins) == 0 {
		return
	}
	for k, v := range headers {
		switch {
		case strings.EqualFold(k, "Origin"):
			if o := credential.Origin(v); o != "" && sourceOrigins[o] {
				headers[k] = newOrigin
			}
		case strings.EqualFold(k, "Referer"):
			if _, refOrigin, refTail, ok := splitURLPrefix(v); ok && sourceOrigins[refOrigin] {
				headers[k] = joinBaseAndSuffix(newOrigin, refTail)
			}
		}
	}
}

// MatchEnvService finds the service and entry whose base_url has the longest prefix
// match against rawURL (adapting ws/wss <-> http/https automatically).
func MatchEnvService(services []*EnvService, rawURL string) (*EnvService, *EnvEntry) {
	scheme, rawOrigin, tail, ok := splitURLPrefix(rawURL)
	if !ok {
		return nil, nil
	}
	isWS := scheme == "ws" || scheme == "wss"
	var bestSvc *EnvService
	var bestEntry *EnvEntry
	bestLen := -1
	for _, svc := range services {
		if svc == nil {
			continue
		}
		for i := range svc.Envs {
			adapted := AdaptBaseURLScheme(svc.Envs[i].BaseURL, isWS)
			_, candOrigin, candPrefixPath, cok := splitURLPrefix(adapted)
			if !cok || candOrigin != rawOrigin {
				continue
			}
			if !matchPrefixPathBoundary(tail, candPrefixPath) {
				continue
			}
			score := len(candOrigin) + len(candPrefixPath)
			if score > bestLen {
				bestLen = score
				bestSvc = svc
				e := svc.Envs[i]
				bestEntry = &e
			}
		}
	}
	return bestSvc, bestEntry
}
