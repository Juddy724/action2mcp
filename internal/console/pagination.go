package console

import (
	"action2mcp/internal/pagination"
	"net/http"
)

func requestedPage(w http.ResponseWriter, r *http.Request) (page pagination.Request, requested, valid bool) {
	query := r.URL.Query()
	if !query.Has("page") && !query.Has("page_size") {
		return page, false, true
	}
	page, err := pagination.Parse(query.Get("page"), query.Get("page_size"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return page, true, false
	}
	return page, true, true
}

func writeList[T any](w http.ResponseWriter, r *http.Request, items []T) {
	page, requested, valid := requestedPage(w, r)
	if !valid {
		return
	}
	if requested {
		writeJSON(w, http.StatusOK, pagination.Slice(page, items))
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func writeListView[T any](w http.ResponseWriter, r *http.Request, items []T, view map[string]any) {
	page, requested, valid := requestedPage(w, r)
	if !valid {
		return
	}
	if requested {
		result := pagination.Slice(page, items)
		view["page"], view["page_size"], view["total"] = result.Page, result.PageSize, result.Total
		items = result.Items
	}
	view["items"] = items
	writeJSON(w, http.StatusOK, view)
}
