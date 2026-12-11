package console

import (
	"action2mcp/internal/analysis"
	"action2mcp/internal/pagination"
	"action2mcp/internal/recording"
	"cmp"
)

func (a *Server) markRecordingLogin(q *recording.Request) {
	if q.Method == "GET" || q.Method == "HEAD" {
		return
	}
	if full, err := a.store.GetRequest(q.ID); err == nil {
		q.IsLogin = analysis.IsLoginRequest(full)
	}
}

func (a *Server) requestListPage(reqs []recording.Request, notes map[int64]recording.Note, noise bool, page pagination.Request) (pagination.Result[recording.Request], map[string]int) {
	items := []recording.Request{}
	reasons := map[string]int{}
	for _, q := range reqs {
		// Older captures have no stored login flag. Only a noisy row with
		// no override can change groups after detecting a login request.
		if q.Noise && notes[q.ID].NoiseOverride == nil {
			a.markRecordingLogin(&q)
		}
		recording.ApplyNote(&q, notes)
		if q.Noise {
			reason := cmp.Or(q.NoiseReason, "无关请求")
			if !q.NoiseHeuristic && q.Note != nil && q.Note.NoiseOverride != nil {
				reason = "手动判定为无关"
				if q.Note.Source == "agent" {
					reason = "AI 判定为无关"
				}
			}
			reasons[reason]++
		}
		if q.Noise == noise {
			items = append(items, q)
		}
	}
	result := pagination.Slice(page, items)
	for i := range result.Items {
		q := &result.Items[i]
		override := q.Note != nil && q.Note.NoiseOverride != nil
		if !q.NoiseHeuristic || override {
			a.markRecordingLogin(q)
			if q.IsLogin && !override {
				q.NoiseReason = ""
			}
		}
	}
	return result, reasons
}
