package store

import (
	"action2mcp/internal/execution"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const envServiceCols = `id,name,description,default_env,env_required,envs,created_at,updated_at`

func scanEnvService(sc interface{ Scan(...any) error }) (*execution.EnvService, error) {
	var sv execution.EnvService
	var req int
	var envsJSON string
	if err := sc.Scan(&sv.ID, &sv.Name, &sv.Description, &sv.DefaultEnv, &req, &envsJSON, &sv.CreatedAt, &sv.UpdatedAt); err != nil {
		return nil, err
	}
	sv.EnvRequired = req != 0
	if strings.TrimSpace(envsJSON) != "" {
		if err := json.Unmarshal([]byte(envsJSON), &sv.Envs); err != nil {
			return nil, fmt.Errorf("服务环境列表无法解析：%w", err)
		}
	}
	if sv.Envs == nil {
		sv.Envs = []execution.EnvEntry{}
	}
	return &sv, nil
}

func (s *Store) ListEnvServices() ([]*execution.EnvService, error) {
	rows, err := s.db.Query(`SELECT ` + envServiceCols + ` FROM env_services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*execution.EnvService{}
	for rows.Next() {
		sv, err := scanEnvService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sv)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetEnvService(id int64) (*execution.EnvService, error) {
	return scanEnvService(s.db.QueryRow(`SELECT `+envServiceCols+` FROM env_services WHERE id=?`, id))
}

func (s *Store) GetEnvServiceByName(name string) (*execution.EnvService, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, sql.ErrNoRows
	}
	return scanEnvService(s.db.QueryRow(`SELECT `+envServiceCols+` FROM env_services WHERE name=?`, name))
}

type toolConfigUpdate struct {
	id     int64
	config string
}

func collectToolEnvServiceUpdates(tx *sql.Tx, oldName, newName string) ([]toolConfigUpdate, error) {
	rows, err := tx.Query(`SELECT id, config FROM tools`)
	if err != nil {
		return nil, err
	}
	var updates []toolConfigUpdate
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		cfg, err := execution.ParseToolConfigJSON(raw)
		if err != nil {
			continue
		}
		changed := false
		if strings.TrimSpace(cfg.EnvService) == oldName {
			cfg.EnvService = newName
			changed = true
		}
		if cfg.GenericHTTP != nil {
			gh := cfg.GenericHTTP
			seen := map[string]bool{}
			next := make([]string, 0, len(gh.AllowedServices))
			listChanged := false
			for _, s := range gh.AllowedServices {
				cur := strings.TrimSpace(s)
				if cur == "" {
					listChanged = true
					continue
				}
				if cur == oldName {
					listChanged = true
					if newName == "" {
						continue
					}
					cur = newName
				}
				if seen[cur] {
					listChanged = true
					continue
				}
				seen[cur] = true
				next = append(next, cur)
			}
			if listChanged {
				gh.AllowedServices = next
				changed = true
			}
			if strings.TrimSpace(gh.DefaultService) == oldName {
				gh.DefaultService = newName
				changed = true
			}
		}
		if !changed {
			continue
		}
		updates = append(updates, toolConfigUpdate{id: id, config: cfg.Marshal()})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return updates, nil
}

func (s *Store) SaveEnvService(sv *execution.EnvService) error {
	if sv == nil {
		return errors.New("服务环境配置不能为空")
	}
	if err := sv.Normalize(); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	ts := now()
	envsJSON := js(sv.Envs)
	if sv.ID == 0 {
		sv.CreatedAt = ts
		sv.UpdatedAt = ts
		r, err := tx.Exec(`INSERT INTO env_services(name,description,default_env,env_required,envs,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
			sv.Name, sv.Description, sv.DefaultEnv, b2i(sv.EnvRequired), envsJSON, sv.CreatedAt, sv.UpdatedAt)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("服务名称 %q 已存在，请换一个", sv.Name)
			}
			return err
		}
		sv.ID, err = r.LastInsertId()
		if err != nil {
			return err
		}
	} else {
		var oldName, createdAt string
		if err := tx.QueryRow(`SELECT name, created_at FROM env_services WHERE id=?`, sv.ID).Scan(&oldName, &createdAt); err != nil {
			if err == sql.ErrNoRows {
				return errors.New("服务环境不存在，无法更新")
			}
			return err
		}
		sv.CreatedAt = createdAt
		sv.UpdatedAt = ts
		if _, err := tx.Exec(`UPDATE env_services SET name=?,description=?,default_env=?,env_required=?,envs=?,updated_at=? WHERE id=?`,
			sv.Name, sv.Description, sv.DefaultEnv, b2i(sv.EnvRequired), envsJSON, sv.UpdatedAt, sv.ID); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("服务名称 %q 已存在，请换一个", sv.Name)
			}
			return err
		}
		if oldName != sv.Name {
			updates, err := collectToolEnvServiceUpdates(tx, oldName, sv.Name)
			if err != nil {
				return err
			}
			for _, u := range updates {
				if _, err := tx.Exec(`UPDATE tools SET config=?, updated_at=?, rev=rev+1 WHERE id=?`, u.config, ts, u.id); err != nil {
					return err
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Ensure sites outside the write transaction because SQLite uses MaxOpenConns(1).
	for _, e := range sv.Envs {
		s.EnsureConfiguredSite(e.BaseURL)
	}
	return nil
}

func (s *Store) DeleteEnvService(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var name string
	if err := tx.QueryRow(`SELECT name FROM env_services WHERE id=?`, id).Scan(&name); err != nil {
		if err == sql.ErrNoRows {
			return errors.New("服务环境不存在")
		}
		return err
	}
	if _, err := tx.Exec(`DELETE FROM env_services WHERE id=?`, id); err != nil {
		return err
	}
	updates, err := collectToolEnvServiceUpdates(tx, name, "")
	if err != nil {
		return err
	}
	ts := now()
	for _, u := range updates {
		if _, err := tx.Exec(`UPDATE tools SET config=?, updated_at=?, rev=rev+1 WHERE id=?`, u.config, ts, u.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pickFreeEnvParamName(t *execution.Tool) string {
	used := map[string]bool{}
	for _, p := range t.Params {
		used[p.Name] = true
	}
	for _, cand := range []string{execution.DefaultEnvParamName, "target_env", "env_name", "a2m_env"} {
		if !used[cand] {
			return cand
		}
	}
	return "a2m_env"
}

// BindToolsToEnvService binds the specified tools to an existing EnvService inside a single transaction.
func (s *Store) BindToolsToEnvService(serviceID int64, toolIDs []int64) (int, error) {
	sv, err := s.GetEnvService(serviceID)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, errors.New("服务环境不存在")
		}
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	seen := map[int64]bool{}
	updated := 0
	for _, tid := range toolIDs {
		if tid <= 0 || seen[tid] {
			continue
		}
		seen[tid] = true
		t, err := scanTool(tx.QueryRow(`SELECT `+toolCols+` FROM tools WHERE id=?`, tid))
		if err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return 0, err
		}
		if execution.IsFlowMethod(t.Method) {
			return 0, fmt.Errorf("自定义流程工具 %s 不支持直接绑定服务环境", t.Name)
		}
		if execution.IsGenericHTTPMethod(t.Method) {
			return 0, fmt.Errorf("通用 HTTP 工具 %s 请在工具编辑页中配置允许的服务环境列表", t.Name)
		}
		if t.ConfigError() != nil {
			return 0, t.ConfigError()
		}
		if strings.TrimSpace(t.Config.EnvService) == sv.Name {
			continue
		}
		t.Config.EnvService = sv.Name
		envParam := t.EffectiveEnvParam()
		conflict := false
		for _, p := range t.Params {
			if p.Name == envParam {
				conflict = true
				break
			}
		}
		if conflict && strings.TrimSpace(t.Config.EnvParam) == "" {
			t.Config.EnvParam = pickFreeEnvParamName(t)
		}
		if err := saveTool(tx, t); err != nil {
			return 0, err
		}
		updated++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}
