package result

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

const (
	jsonBodyBudget    = MaxHTTPBytes - 2*1024
	jsonPathBudget    = 1024
	maxJSONPruneDepth = 32
)

type jsonLimit struct {
	reason    string
	paths     []string
	pathBytes int
	morePaths bool
}

func isJSONContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return strings.HasSuffix(mediaType, "/json") || strings.HasSuffix(mediaType, "+json")
}

func (r *Response) limitJSON(raw string) {
	limit := &jsonLimit{}
	r.jsonLimit = limit
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(strings.TrimPrefix(raw, "\ufeff"))); err != nil {
		r.Body, r.Error, r.Truncated = "null", "上游返回的 JSON 无法解析", true
		limit.reason = "invalid_json"
		return
	}
	if compact.Len() <= jsonBodyBudget {
		r.Body = compact.String()
		return
	}
	limit.reason = "output_limit"
	r.Truncated = true
	data := limit.fit(compact.Bytes(), jsonBodyBudget, "", 0)
	if data == nil {
		data = []byte("null")
	}
	r.Body = string(data)
}

var jsonPointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

func (l *jsonLimit) omit(path string) {
	if len(path) <= jsonPathBudget-l.pathBytes {
		encoded, _ := json.Marshal(path)
		if l.pathBytes+len(encoded)+1 <= jsonPathBudget {
			l.paths = append(l.paths, path)
			l.pathBytes += len(encoded) + 1
			return
		}
	}
	l.morePaths = true
}

// fit preserves complete values. Prefer small object members (such as IDs and
// status fields), and retain arrays as a prefix of complete elements.
func (l *jsonLimit) fit(raw json.RawMessage, budget int, path string, depth int) json.RawMessage {
	if len(raw) <= budget {
		return raw
	}
	if budget < 2 || depth >= maxJSONPruneDepth {
		l.omit(path)
		return nil
	}
	switch raw[0] {
	case '{':
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields) // raw was validated and compacted once
		keys := make([]string, 0, len(fields))
		for key := range fields {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			left, right := len(fields[keys[i]]), len(fields[keys[j]])
			if left != right {
				return left < right
			}
			return keys[i] < keys[j]
		})
		out := []byte{'{'}
		for _, key := range keys {
			name, _ := json.Marshal(key)
			comma := len(out) > 1
			available := budget - len(out) - len(name) - 2 // colon and closing brace
			if comma {
				available--
			}
			value := l.fit(fields[key], available, path+"/"+jsonPointerEscaper.Replace(key), depth+1)
			if value == nil {
				continue
			}
			if comma {
				out = append(out, ',')
			}
			out = append(out, name...)
			out = append(out, ':')
			out = append(out, value...)
		}
		return append(out, '}')
	case '[':
		var elements []json.RawMessage
		_ = json.Unmarshal(raw, &elements)
		out := []byte{'['}
		for i, element := range elements {
			needed := len(element) + 1 // closing bracket
			if i > 0 {
				needed++
			}
			if len(out)+needed > budget {
				l.omit(path)
				break
			}
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, element...)
		}
		return append(out, ']')
	default:
		l.omit(path)
		return nil
	}
}

// LimitJSON compacts raw JSON and prunes it to fit budget bytes while keeping
// the output valid JSON. When budget <= 0, jsonBodyBudget is used.
func LimitJSON(raw string, budget int) (fitted json.RawMessage, truncated bool, reason string, omittedPaths []string, moreOmitted bool) {
	if budget <= 0 {
		budget = jsonBodyBudget
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(strings.TrimPrefix(raw, "\ufeff"))); err != nil {
		return nil, true, "invalid_json", nil, false
	}
	if compact.Len() <= budget {
		return json.RawMessage(compact.Bytes()), false, "", nil, false
	}
	limit := &jsonLimit{reason: "output_limit"}
	data := limit.fit(compact.Bytes(), budget, "", 0)
	if data == nil {
		data = json.RawMessage("null")
	}
	return data, true, limit.reason, limit.paths, limit.morePaths
}

// JSONEnvelope renders an over-limit JSON result after the caller supplies
// its normal text scrubbing policy. The original JSON is nested under data.
func (r *Response) JSONEnvelope(relogged bool, scrub func(string) string) (string, bool) {
	if r.jsonLimit == nil {
		return "", false
	}
	envelope := struct {
		HTTPStatus       int             `json:"http_status"`
		Outcome          string          `json:"outcome,omitempty"`
		Error            string          `json:"error,omitempty"`
		Relogged         bool            `json:"relogged,omitempty"`
		Truncated        bool            `json:"truncated"`
		TruncationReason string          `json:"truncation_reason,omitempty"`
		OmittedPaths     []string        `json:"omitted_paths,omitempty"`
		MoreOmittedPaths bool            `json:"more_omitted_paths,omitempty"`
		Data             json.RawMessage `json:"data"`
	}{
		HTTPStatus: r.Status, Outcome: r.Outcome, Error: scrub(r.Error), Relogged: relogged,
		Truncated: r.Truncated, TruncationReason: r.jsonLimit.reason, MoreOmittedPaths: r.jsonLimit.morePaths,
	}
	data := json.RawMessage(scrub(r.Body))
	if json.Valid(data) {
		envelope.Data = data
		for _, path := range r.jsonLimit.paths {
			envelope.OmittedPaths = append(envelope.OmittedPaths, scrub(path))
		}
	} else {
		envelope.Truncated, envelope.TruncationReason = true, "redaction"
		envelope.MoreOmittedPaths = false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(envelope); err != nil || buf.Len() > MaxHTTPBytes || !json.Valid(buf.Bytes()) {
		envelope.Data, envelope.OmittedPaths = nil, nil
		envelope.Truncated, envelope.TruncationReason, envelope.MoreOmittedPaths = true, "output_limit", false
		if envelope.Error != "" {
			envelope.Error = "响应超过结果大小限制"
		}
		buf.Reset()
		_ = enc.Encode(envelope)
	}
	r.Truncated = envelope.Truncated
	return strings.TrimSuffix(buf.String(), "\n"), true
}
