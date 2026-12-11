package browser

import (
	sitecfg "action2mcp/internal/site"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// loginTab is a page opened by Action2MCP itself (background re-login or a login window).
type Tab struct {
	bs               *Session
	targetID         string
	session          string
	browserContextID string
}

func (bs *Session) userAgent() string {
	var v struct {
		UserAgent string `json:"userAgent"`
	}
	bs.call("", "Browser.getVersion", nil, &v)
	return strings.ReplaceAll(v.UserAgent, "HeadlessChrome", "Chrome")
}

// openTab opens u in a new tab (in the background when possible) and attaches to it.
func (bs *Session) OpenTab(u string, background bool) (*Tab, error) {
	var r struct {
		TargetID string `json:"targetId"`
	}
	p := map[string]any{"url": "about:blank"}
	if background {
		p["background"] = true
	}
	if err := bs.call("", "Target.createTarget", p, &r); err != nil {
		return nil, err
	}
	bs.mu.Lock()
	if bs.ignore == nil {
		bs.ignore = map[string]bool{}
	}
	bs.ignore[r.TargetID] = true
	bs.mu.Unlock()
	var at struct {
		SessionID string `json:"sessionId"`
	}
	if err := bs.call("", "Target.attachToTarget", map[string]any{"targetId": r.TargetID, "flatten": true}, &at); err != nil {
		bs.call("", "Target.closeTarget", map[string]any{"targetId": r.TargetID}, nil)
		return nil, err
	}
	t := &Tab{bs: bs, targetID: r.TargetID, session: at.SessionID}
	if bs.headless {
		// Headless login tabs attach explicitly. The first document may issue
		// its only authenticated request before asynchronous page setup runs.
		if err := bs.call(t.session, "Network.enable", map[string]any{"maxPostDataSize": 262144}, nil); err != nil {
			t.Close()
			return nil, err
		}
		if ua := bs.userAgent(); ua != "" {
			bs.call(t.session, "Emulation.setUserAgentOverride", map[string]any{"userAgent": ua, "acceptLanguage": "zh-CN,zh;q=0.9,en;q=0.8"}, nil)
		}
	}
	bs.call(t.session, "Runtime.runIfWaitingForDebugger", nil, nil)
	if err := t.Navigate(u); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// OpenIsolatedTab opens u in a clean isolated browser context (empty cookies and storage).
func (bs *Session) OpenIsolatedTab(u string) (*Tab, error) {
	if bs == nil {
		return nil, errors.New("浏览器会话不可用")
	}
	var bc struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := bs.call("", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &bc); err != nil {
		return nil, err
	}
	var r struct {
		TargetID string `json:"targetId"`
	}
	if err := bs.call("", "Target.createTarget", map[string]any{
		"url":              "about:blank",
		"browserContextId": bc.BrowserContextID,
		"background":       true,
	}, &r); err != nil {
		if bc.BrowserContextID != "" {
			bs.call("", "Target.disposeBrowserContext", map[string]any{"browserContextId": bc.BrowserContextID}, nil)
		}
		return nil, err
	}
	bs.mu.Lock()
	if bs.ignore == nil {
		bs.ignore = map[string]bool{}
	}
	bs.ignore[r.TargetID] = true
	bs.mu.Unlock()
	var at struct {
		SessionID string `json:"sessionId"`
	}
	if err := bs.call("", "Target.attachToTarget", map[string]any{"targetId": r.TargetID, "flatten": true}, &at); err != nil {
		bs.call("", "Target.closeTarget", map[string]any{"targetId": r.TargetID}, nil)
		if bc.BrowserContextID != "" {
			bs.call("", "Target.disposeBrowserContext", map[string]any{"browserContextId": bc.BrowserContextID}, nil)
		}
		return nil, err
	}
	t := &Tab{bs: bs, targetID: r.TargetID, session: at.SessionID, browserContextID: bc.BrowserContextID}
	if bs.headless {
		if ua := bs.userAgent(); ua != "" {
			bs.call(t.session, "Emulation.setUserAgentOverride", map[string]any{"userAgent": ua, "acceptLanguage": "zh-CN,zh;q=0.9,en;q=0.8"}, nil)
		}
	}
	bs.call(t.session, "Runtime.runIfWaitingForDebugger", nil, nil)
	if err := bs.call(t.session, "Page.navigate", map[string]any{"url": u}, nil); err != nil {
		debugf("navigate %s: %v", u, err)
	}
	return t, nil
}

func (t *Tab) Eval(expr string, out any) error {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := t.bs.call(t.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, &r); err != nil {
		return err
	}
	if r.ExceptionDetails != nil {
		return errors.New(r.ExceptionDetails.Text)
	}
	if out != nil && len(r.Result.Value) > 0 {
		return json.Unmarshal(r.Result.Value, out)
	}
	return nil
}

func (t *Tab) Info() (sitecfg.PageInfo, error) {
	var s string
	var pi sitecfg.PageInfo
	if err := t.Eval(pageInfoJS, &s); err != nil {
		return pi, err
	}
	err := json.Unmarshal([]byte(s), &pi)
	return pi, err
}

func (t *Tab) Close() {
	if t == nil || t.bs == nil {
		return
	}
	t.bs.call("", "Target.closeTarget", map[string]any{"targetId": t.targetID}, nil)
	if t.browserContextID != "" {
		t.bs.call("", "Target.disposeBrowserContext", map[string]any{"browserContextId": t.browserContextID}, nil)
	}
}

func (t *Tab) Cookies() ([]Cookie, error) {
	if t == nil || t.bs == nil {
		return nil, errors.New("登录窗口不可用")
	}
	return t.bs.cookiesForContext(t.browserContextID)
}

func (t *Tab) Navigate(u string) error {
	if t == nil || t.bs == nil {
		return errors.New("登录窗口不可用")
	}
	return t.bs.call(t.session, "Page.navigate", map[string]any{"url": u}, nil)
}

func (t *Tab) Reload() error {
	if t == nil || t.bs == nil {
		return errors.New("登录窗口不可用")
	}
	return t.bs.call(t.session, "Page.reload", map[string]any{"ignoreCache": true}, nil)
}

func (t *Tab) Activate() {
	t.bs.call("", "Target.activateTarget", map[string]any{"targetId": t.targetID}, nil)
	t.bs.call(t.session, "Page.bringToFront", nil, nil)
}

// setCookies writes cookies into the browser (host-only cookies via url, domain cookies via domain).
func (bs *Session) SetCookies(cs []Cookie) error {
	params := []map[string]any{}
	nowS := float64(time.Now().Unix())
	for _, c := range cs {
		if !c.Session && c.Expires > 0 && c.Expires < nowS {
			continue
		}
		p := map[string]any{"name": c.Name, "value": c.Value, "path": c.Path, "secure": c.Secure, "httpOnly": c.HTTPOnly}
		if c.Path == "" {
			p["path"] = "/"
		}
		if strings.HasPrefix(c.Domain, ".") {
			p["domain"] = c.Domain
		} else {
			scheme := "http"
			if c.Secure {
				scheme = "https"
			}
			p["url"] = scheme + "://" + c.Domain + p["path"].(string)
		}
		if !c.Session && c.Expires > 0 {
			p["expires"] = c.Expires
		}
		params = append(params, p)
	}
	if len(params) == 0 {
		return nil
	}
	return bs.call("", "Storage.setCookies", map[string]any{"cookies": params}, nil)
}

// restoreCookies puts saved cookies the browser does not have (typically session cookies that
// were lost when the browser was closed) back into a freshly started browser.
func (a *Manager) restoreCookies(bs *Session) {
	have, err := bs.Cookies()
	if err != nil {
		return
	}
	k := func(c Cookie) string { return c.Name + "|" + strings.ToLower(c.Domain) + "|" + c.Path }
	seen := map[string]bool{}
	for _, c := range have {
		seen[k(c)] = true
	}
	var miss []Cookie
	for _, c := range a.repo.AllCookies() {
		if !seen[k(c)] {
			miss = append(miss, c)
		}
	}
	if len(miss) > 0 {
		err := bs.SetCookies(miss)
		debugf("restored %d saved cookies into browser: %v", len(miss), err)
	}
}

// ---------- shared browser acquisition ----------

// acquireBrowser returns the running dedicated browser or starts a headless one. Every call
// must be paired with releaseBrowser.
func (a *Manager) AcquireBrowser() (*Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.browser != nil && a.browser.Alive() {
		a.browser.users++
		return a.browser, nil
	}
	hb, err := a.Launch(true)
	if err != nil {
		return nil, err
	}
	a.browser = hb
	hb.users = 1
	return hb, nil
}

func (a *Manager) ReleaseBrowser(bs *Session) {
	a.mu.Lock()
	bs.users--
	if bs.users < 0 {
		bs.users = 0
	}
	idle := bs.users == 0 && bs.headless
	a.mu.Unlock()
	if !idle {
		return
	}
	time.AfterFunc(15*time.Second, func() {
		a.mu.Lock()
		if a.browser == bs && bs.users == 0 {
			a.browser = nil
			a.mu.Unlock()
			bs.Close()
			return
		}
		a.mu.Unlock()
	})
}

// evictHeadless closes a background (headless) browser once nobody uses it, so a visible
// window can be started on the same profile.
func (a *Manager) EvictHeadless(wait time.Duration) {
	end := time.Now().Add(wait)
	for {
		a.mu.Lock()
		bs := a.browser
		if bs == nil || !bs.Alive() || !bs.headless {
			a.mu.Unlock()
			return
		}
		if bs.users == 0 || time.Now().After(end) {
			a.browser = nil
			a.mu.Unlock()
			if cs, err := bs.Cookies(); err == nil && len(cs) > 0 {
				a.repo.ReplaceCookies(cs)
			}
			bs.Close()
			return
		}
		a.mu.Unlock()
		time.Sleep(200 * time.Millisecond)
	}
}

// openVisibleTab shows u in a visible window of the dedicated browser and brings it to front.
func (a *Manager) OpenVisibleTab(u string) (*Session, *Tab, error) {
	a.EvictHeadless(30 * time.Second)
	a.mu.Lock()
	bs := a.browser
	if bs != nil && bs.Alive() && !bs.headless {
		a.mu.Unlock()
		t, err := bs.OpenTab(u, false)
		if err != nil {
			return nil, nil, err
		}
		t.Activate()
		return bs, t, nil
	}
	nb, err := a.Launch(false)
	if err != nil {
		a.mu.Unlock()
		return nil, nil, err
	}
	a.browser = nb
	a.mu.Unlock()
	// use the initial window's tab
	var sess string
	select {
	case sess = <-nb.firstPg:
	case <-time.After(10 * time.Second):
	}
	if sess == "" {
		t, err := nb.OpenTab(u, false)
		return nb, t, err
	}
	nb.mu.Lock()
	tid := nb.pages[sess]
	nb.mu.Unlock()
	t := &Tab{bs: nb, targetID: tid, session: sess}
	nb.call(sess, "Page.navigate", map[string]any{"url": u}, nil)
	t.Activate()
	return nb, t, nil
}

const pageInfoJS = `(function(){var p=null;var ps=document.querySelectorAll('input[type=password]');for(var i=0;i<ps.length;i++){var e=ps[i];if(e.offsetParent!==null||e.getClientRects().length){p=e;break}}
var t='';try{t=(document.body&&document.body.innerText||'').slice(0,3000)}catch(e){}
var frames=Array.from(document.querySelectorAll('iframe[src]')).filter(f=>{
  var r=f.getBoundingClientRect(),s=getComputedStyle(f);
  return r.width>0&&r.height>0&&s.visibility==='visible'&&s.opacity!=='0';
}).map(f=>{try{var u=new URL(f.src);return u.origin+u.pathname}catch(e){return ''}});
return JSON.stringify({h:location.href,r:document.readyState,p:!!p,t:t,f:frames})})()`
