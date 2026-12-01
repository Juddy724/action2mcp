package mcpserver

import (
	"action2mcp/internal/execution"
	"action2mcp/internal/mcp"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	resultSnapshotLimit = 8
	resultSnapshotTTL   = 15 * time.Minute
	resultPageBytes     = 8 * 1024 // leaves room for JSON string escaping
)

type resultSnapshot struct {
	id          string
	session     *mcp.Session
	toolID, rev int64
	body        string
	expires     time.Time
}

// resultSnapshots keeps bounded scrubbed responses in memory for their originating sessions.
type resultSnapshots struct {
	mu      sync.Mutex
	entries []resultSnapshot
}

func (c *resultSnapshots) expire() {
	now := time.Now()
	c.entries = slices.DeleteFunc(c.entries, func(r resultSnapshot) bool { return !now.Before(r.expires) })
}

func (c *resultSnapshots) has(sess *mcp.Session) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	return slices.ContainsFunc(c.entries, func(r resultSnapshot) bool { return r.session == sess })
}

func (c *resultSnapshots) save(sess *mcp.Session, tool *execution.Tool, body string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	if len(c.entries) >= resultSnapshotLimit {
		c.entries = slices.Delete(c.entries, 0, 1)
	}
	first := !slices.ContainsFunc(c.entries, func(r resultSnapshot) bool { return r.session == sess })
	r := resultSnapshot{id: randID(), session: sess, toolID: tool.ID, rev: tool.Rev, body: body, expires: time.Now().Add(resultSnapshotTTL)}
	c.entries = append(c.entries, r)
	return r.id, first
}

func (c *resultSnapshots) get(sess *mcp.Session, id string) (resultSnapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	for _, r := range c.entries {
		if r.id == id && r.session == sess {
			return r, true
		}
	}
	return resultSnapshot{}, false
}

func readResultToolDef() map[string]any {
	return map[string]any{
		"name": mcp.ReadResultTool, "title": "分段读取工具结果",
		"description": "读取截断结果的完整 JSON 或指定 JSON Pointer 字段。以 result_id 定位原结果，从 offset=0 开始，按 next_offset 继续读取并按顺序拼接 chunk。next_offset 为 null 时读完。字符串字段的 chunk 是解码后的文本。",
		"inputSchema": map[string]any{
			"type": "object", "required": []string{"result_id"},
			"properties": map[string]any{
				"result_id": map[string]any{"type": "string", "description": "截断结果返回的 result_id"},
				"path":      map[string]any{"type": "string", "description": "JSON Pointer，例如 /body/content。留空读取整个 JSON"},
				"offset":    map[string]any{"type": "integer", "minimum": 0, "default": 0, "description": "字节偏移，续读时使用上一页的 next_offset"},
			},
		},
		"annotations": mcp.Annotations(true, false, true),
	}
}

func (a *Server) attachResultReference(mc *mcp.Call, tool *execution.Tool, text, snapshot string) string {
	var envelope map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &envelope) != nil || envelope == nil {
		return text
	}
	id, first := a.results.save(mc.Session, tool, snapshot)
	envelope["result_id"], _ = json.Marshal(id)
	envelope["read_more"], _ = json.Marshal("用 read_tool_result(result_id, path, offset) 续读。path 可选 omitted_paths 中的字段，例如 /body/content。offset 从 0 开始，按 next_offset 读取并拼接 chunk，直到 next_offset 为 null。若列表未刷新，用 call_pack_tool 调用。")
	if first {
		mc.NotifyToolsChanged()
	}
	return string(execution.CompactJSON(envelope))
}

func (a *Server) readToolResult(mc *mcp.Call, args map[string]any) any {
	id, _ := args["result_id"].(string)
	if id == "" {
		return mcp.TextResult("请提供截断结果中的 result_id", true)
	}
	if mc == nil || !mc.Session.HasID() {
		return mcp.TextResult("请在原 MCP 会话中继续读取", true)
	}
	snapshot, ok := a.results.get(mc.Session, id)
	if !ok {
		return mcp.TextResult("结果已过期或当前会话无法访问", true)
	}
	rev, err := a.repo.EnabledToolRevision(snapshot.toolID)
	if err != nil || rev != snapshot.rev {
		return mcp.TextResult("原工具已修改或关闭，结果无法继续读取", true)
	}
	path, stringPath := args["path"].(string)
	if args["path"] != nil && !stringPath {
		return mcp.TextResult("path 必须是 JSON Pointer 字符串", true)
	}
	value, format, err := snapshotValue(snapshot.body, path)
	if err != nil {
		return mcp.TextResult(err.Error(), true)
	}
	offset := 0
	if args["offset"] != nil {
		n, ok := args["offset"].(float64)
		if !ok || n < 0 || n > float64(len(value)) || math.Trunc(n) != n {
			return mcp.TextResult("offset 必须是有效的字节偏移，请使用上一页的 next_offset", true)
		}
		offset = int(n)
	}
	if offset < len(value) && !utf8.RuneStart(value[offset]) {
		return mcp.TextResult("offset 必须对齐 UTF-8 字符，请使用上一页的 next_offset", true)
	}
	end := min(offset+resultPageBytes, len(value))
	for end < len(value) && !utf8.RuneStart(value[end]) {
		end--
	}
	var next *int
	if end < len(value) {
		next = &end
	}
	return mcp.TextResult(string(execution.CompactJSON(map[string]any{
		"chunk": value[offset:end], "format": format, "offset": offset, "next_offset": next, "total_bytes": len(value),
	})), false)
}

var jsonPointerUnescape = strings.NewReplacer("~1", "/", "~0", "~")

func snapshotValue(body, path string) (string, string, error) {
	if path == "" {
		return body, "json", nil
	}
	if !strings.HasPrefix(path, "/") {
		return "", "", errors.New("path 必须使用以 / 开头的 JSON Pointer")
	}
	current := json.RawMessage(body)
	for part := range strings.SplitSeq(path[1:], "/") {
		for i := 0; i < len(part); i++ {
			if part[i] == '~' && (i+1 == len(part) || part[i+1] != '0' && part[i+1] != '1') {
				return "", "", errors.New("path 包含无效的 JSON Pointer 转义")
			}
		}
		key := jsonPointerUnescape.Replace(part)
		switch current[0] {
		case '{':
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(current, &fields)
			current = fields[key]
		case '[':
			var items []json.RawMessage
			_ = json.Unmarshal(current, &items)
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(items) || strconv.Itoa(i) != key {
				return "", "", errors.New("path 对应的数组项不存在")
			}
			current = items[i]
		default:
			return "", "", errors.New("path 对应的字段不存在")
		}
		if len(current) == 0 {
			return "", "", errors.New("path 对应的字段不存在")
		}
	}
	if current[0] == '"' {
		var value string
		if err := json.Unmarshal(current, &value); err != nil {
			return "", "", err
		}
		return value, "text", nil
	}
	return string(current), "json", nil
}
