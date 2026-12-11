package execution

import (
	"action2mcp/internal/domain"
	"action2mcp/internal/vault"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Sessions mediates login state without transferring its locks or generations.
// Begin takes the generation snapshot and checks pending login before the first request.
type Sessions interface {
	Begin(rawURL string) (Session, error)
	// ReloginWS reports whether the provider requires post-login header harvesting.
	ReloginWS(rawURL string) (waitHeaders bool, err error)
}
type Session interface {
	Origin() string
	DisplayName() string
	NotLoggedIn(status int, body, contentType string, hops []string, rawURL string) (bool, string)
	MarkValid()
	Relogin() error
	Invalid(message string) error
}

// Console refreshes a generated SQL tool and supplies display-only configuration.
// It cannot access the frozen request, substitutions or credential state.
type Console interface {
	Refresh(*Tool, map[string]any) (*Tool, error)
	Preview(*Tool, map[string]any) (name, alias string, hide []string, ok bool)
}
type Options struct {
	Vault          *vault.Vault
	ConsolePort    int
	HTTPClient     *http.Client
	Cookies        func(string) ([]Cookie, string)
	ProfileCookies func() ([]Cookie, error)
	ReplaceCookies func([]Cookie)
	Header         func(string, string) (string, error)
	Sessions       Sessions
	Console        Console
	EnvService     func(name string) *EnvService
	Now            func() time.Time
	Debug          func(string, ...any)
}

// Engine owns tool preparation, credential binding, security policy and HTTP/WS
// execution. Browser/login state and persistence remain behind explicit ports.
type Engine struct {
	vault          *vault.Vault
	guard          HTTPGuard
	httpClient     *http.Client
	cookies        func(string) ([]Cookie, string)
	profileCookies func() ([]Cookie, error)
	replaceCookies func([]Cookie)
	header         func(string, string) (string, error)
	sessions       Sessions
	console        Console
	envService     func(name string) *EnvService
	prepareNow     func() time.Time
	debug          func(string, ...any)
}

func New(o Options) *Engine {
	return &Engine{vault: o.Vault, guard: HTTPGuard{ConsolePort: o.ConsolePort}, httpClient: o.HTTPClient, cookies: o.Cookies, profileCookies: o.ProfileCookies, replaceCookies: o.ReplaceCookies, header: o.Header, sessions: o.Sessions, console: o.Console, envService: o.EnvService, prepareNow: o.Now, debug: o.Debug}
}

func (a *Engine) resolveToolEnv(t *Tool, args map[string]any) (*Tool, *EnvService, error) {
	if t == nil || IsFlowMethod(t.Method) || strings.TrimSpace(t.Config.EnvService) == "" {
		return t, nil, nil
	}
	if a == nil || a.envService == nil {
		return nil, nil, fmt.Errorf("服务环境「%s」不可用", t.Config.EnvService)
	}
	svc := a.envService(t.Config.EnvService)
	if svc == nil || len(svc.Envs) == 0 {
		return nil, nil, fmt.Errorf("绑定的服务环境「%s」不存在或未配置任何环境", t.Config.EnvService)
	}
	paramName := t.EffectiveEnvParam()
	rawEnv := ""
	if args != nil {
		if v, ok := args[paramName]; ok && v != nil {
			rawEnv = strings.TrimSpace(domain.ArgumentText(v))
		}
	}
	if rawEnv == "" {
		if svc.EnvRequired {
			return nil, nil, fmt.Errorf("缺少必需的环境参数 %s（可选：%s）", paramName, svc.EnvKeySummary())
		}
		rawEnv = svc.EffectiveDefaultEnv()
	}
	target, ok := svc.LookupEnv(rawEnv)
	if !ok {
		return nil, nil, fmt.Errorf("未知环境 %q（服务「%s」仅支持：%s）", rawEnv, svc.Name, svc.EnvKeySummary())
	}
	newURL, oldOrigin, newOrigin, err := RewriteToolURL(t.URL, IsWSMethod(t.Method), svc, target)
	if err != nil {
		return nil, nil, err
	}
	clone := *t
	clone.URL = newURL
	clone.Headers = make(map[string]string, len(t.Headers))
	for k, v := range t.Headers {
		clone.Headers[k] = v
	}
	RewriteOriginRefererHeaders(clone.Headers, svc, oldOrigin, newOrigin, target)
	return &clone, svc, nil
}

// LoginErr is a login problem explained in Chinese for the AI / user.
type LoginErr struct{ Msg string }

func (e *LoginErr) Error() string { return e.Msg }
