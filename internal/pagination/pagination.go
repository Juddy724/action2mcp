package pagination

import (
	"database/sql"
	"errors"
	"strconv"
)

type Request struct {
	Number int
	Size   int
}

type Bounds struct {
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	Total    int `json:"total"`
}

type Result[T any] struct {
	Bounds
	Items []T `json:"items"`
}

func Parse(page, size string) (Request, error) {
	req := Request{Number: 1, Size: 25}
	if page != "" {
		n, err := strconv.Atoi(page)
		if err != nil || n < 1 {
			return Request{}, errors.New("page 必须是正整数")
		}
		req.Number = n
	}
	if size != "" {
		n, err := strconv.Atoi(size)
		if err != nil || (n != 25 && n != 50 && n != 100) {
			return Request{}, errors.New("page_size 只能是 25、50 或 100")
		}
		req.Size = n
	}
	return req, nil
}

func (r Request) Bounds(total int) Bounds {
	if total == 0 {
		return Bounds{Page: 1, PageSize: r.Size}
	}
	last := (total-1)/r.Size + 1
	return Bounds{Page: min(r.Number, last), PageSize: r.Size, Total: total}
}

func (b Bounds) Offset() int { return (b.Page - 1) * b.PageSize }

func Slice[T any](r Request, items []T) Result[T] {
	bounds := r.Bounds(len(items))
	if len(items) == 0 {
		return Result[T]{Bounds: bounds, Items: []T{}}
	}
	start := bounds.Offset()
	return Result[T]{Bounds: bounds, Items: items[start:min(len(items), start+bounds.PageSize)]}
}

// Query counts and reads the selected rows in one snapshot. The row query uses
// the same filters as the count query and puts its unique ordering before LIMIT.
func Query[T any](db *sql.DB, req Request, countSQL, rowSQL string, scan func(*sql.Rows) (T, error), args ...any) (Result[T], error) {
	tx, err := db.Begin()
	if err != nil {
		return Result[T]{}, err
	}
	defer tx.Rollback()
	var total int
	if err := tx.QueryRow(countSQL, args...).Scan(&total); err != nil {
		return Result[T]{}, err
	}
	result := Result[T]{Bounds: req.Bounds(total), Items: []T{}}
	if total == 0 {
		return result, nil
	}
	queryArgs := append(args, result.PageSize, result.Offset())
	rows, err := tx.Query(rowSQL+" LIMIT ? OFFSET ?", queryArgs...)
	if err != nil {
		return Result[T]{}, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return Result[T]{}, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}
