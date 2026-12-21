package console

import (
	"action2mcp/internal/execution"
	"action2mcp/internal/pagination"
	"action2mcp/internal/store"
	"cmp"
	"net/url"
	"slices"
	"strings"
)

type toolListRow struct {
	*execution.Tool
	IsWrite bool `json:"is_write"`
}

type toolListIdentity struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type toolGroup struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Count   int    `json:"count"`
	Enabled *bool  `json:"enabled,omitempty"`
}

type toolListResult struct {
	pagination.Result[toolListRow]
	Catalog    []toolListIdentity `json:"catalog"`
	Groups     []toolGroup        `json:"groups"`
	Unpacked   int                `json:"unpacked"`
	Group      string             `json:"group"`
	MatchedIDs []int64            `json:"matched_ids"`
}

func toolHostGroup(t *execution.Tool) (key, label string) {
	if execution.IsGenericHTTPMethod(t.Method) {
		return "__GENERIC_HTTP__", "通用 HTTP 直调"
	}
	if execution.IsFlowMethod(t.Method) {
		return "__FLOW__", "自定义编排 / 脚本"
	}
	u, err := url.Parse(t.URL)
	if err == nil && u.Host != "" {
		host := strings.ToLower(u.Host)
		if (u.Scheme == "http" || u.Scheme == "ws") && u.Port() == "80" ||
			(u.Scheme == "https" || u.Scheme == "wss") && u.Port() == "443" {
			host = strings.TrimSuffix(host, ":"+u.Port())
		}
		return host, host
	}
	scheme, rest, ok := strings.Cut(t.URL, "://")
	if ok && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		host := strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '?' || r == '#' })
		if len(host) > 0 && !strings.HasPrefix(rest, "/") {
			return host[0], host[0]
		}
	}
	return "__OTHER__", "其他地址 / 变量域名"
}

func toolIsWrite(t *execution.Tool) bool {
	switch t.Config.EffectiveOpKind() {
	case execution.OpKindRead:
		return false
	case execution.OpKindWrite:
		return true
	}
	if t.Config.SqlGuardEnabled() {
		return false
	}
	switch strings.ToUpper(t.Method) {
	case "POST", "PUT", "PATCH", "DELETE", "WS":
		return true
	case "FLOW":
		return t.Approval == "always"
	case "HTTP":
		if t.Approval == "always" {
			return true
		}
		if t.Config.GenericHTTP != nil {
			for _, m := range t.Config.GenericHTTP.EffectiveAllowedMethods() {
				switch strings.ToUpper(strings.TrimSpace(m)) {
				case "POST", "PUT", "PATCH", "DELETE":
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

func toolMatches(row toolListRow, hostLabel, search, filter string) bool {
	switch filter {
	case "write":
		if !row.IsWrite {
			return false
		}
	case "approval":
		if row.Approval != "always" {
			return false
		}
	case "flow":
		if !execution.IsFlowMethod(row.Method) {
			return false
		}
	case "http":
		if !execution.IsGenericHTTPMethod(row.Method) {
			return false
		}
	}
	if search == "" {
		return true
	}
	for _, field := range []string{row.Name, row.Title, row.Description, row.URL, hostLabel} {
		if strings.Contains(strings.ToLower(field), search) {
			return true
		}
	}
	for _, pack := range row.Packs {
		if strings.Contains(strings.ToLower(pack), search) {
			return true
		}
	}
	for _, param := range row.Params {
		if strings.Contains(strings.ToLower(param.Name), search) {
			return true
		}
	}
	return false
}

func pageTools(tools []*execution.Tool, packs []*store.Pack, req pagination.Request, query url.Values) toolListResult {
	result := toolListResult{
		Catalog: make([]toolListIdentity, 0, len(tools)),
		Groups:  []toolGroup{},
		Group:   query.Get("group"),
	}
	byHost := query.Get("dim") == "host"
	hostGroups := map[string]*toolGroup{}
	packCounts := map[string]int{}
	for _, t := range tools {
		result.Catalog = append(result.Catalog, toolListIdentity{ID: t.ID, Name: t.Name})
		if len(t.Packs) == 0 {
			result.Unpacked++
		}
		for _, p := range t.Packs {
			packCounts[p]++
		}
		if byHost {
			key, label := toolHostGroup(t)
			if hostGroups[key] == nil {
				hostGroups[key] = &toolGroup{Key: key, Label: label}
			}
			hostGroups[key].Count++
		}
	}
	if byHost {
		for _, group := range hostGroups {
			result.Groups = append(result.Groups, *group)
		}
		slices.SortFunc(result.Groups, func(a, b toolGroup) int {
			aSpecial, bSpecial := strings.HasPrefix(a.Key, "__"), strings.HasPrefix(b.Key, "__")
			if aSpecial != bSpecial {
				if aSpecial {
					return 1
				}
				return -1
			}
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label))
		})
	} else {
		for _, p := range packs {
			result.Groups = append(result.Groups, toolGroup{Key: p.Name, Label: p.Name, Count: packCounts[p.Name], Enabled: &p.Enabled})
		}
	}
	if result.Group != "ALL" && result.Group != "UNPACKED" &&
		!slices.ContainsFunc(result.Groups, func(group toolGroup) bool { return group.Key == result.Group }) {
		result.Group = "ALL"
	}

	search := strings.ToLower(strings.TrimSpace(query.Get("q")))
	rows := []toolListRow{}
	for _, t := range tools {
		host, hostLabel := toolHostGroup(t)
		group := result.Group
		if group != "ALL" {
			switch {
			case group == "UNPACKED":
				if len(t.Packs) > 0 {
					continue
				}
			case byHost:
				if host != group {
					continue
				}
			default:
				if !slices.Contains(t.Packs, group) {
					continue
				}
			}
		}
		row := toolListRow{Tool: t, IsWrite: toolIsWrite(t)}
		if toolMatches(row, hostLabel, search, query.Get("filter")) {
			rows = append(rows, row)
		}
	}
	sortMode := query.Get("sort")
	slices.SortStableFunc(rows, func(a, b toolListRow) int {
		switch sortMode {
		case "name":
			return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "method":
			return cmp.Or(cmp.Compare(a.Method, b.Method), cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
		default:
			return cmp.Or(cmp.Compare(cmp.Or(b.UpdatedAt, b.CreatedAt), cmp.Or(a.UpdatedAt, a.CreatedAt)), cmp.Compare(b.ID, a.ID))
		}
	})
	result.MatchedIDs = make([]int64, 0, len(rows))
	for _, row := range rows {
		result.MatchedIDs = append(result.MatchedIDs, row.ID)
	}
	result.Result = pagination.Slice(req, rows)
	return result
}
