// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"errors"
)

// SSHHost contains data only. Never store SSH directives or credentials.
type SSHHost struct {
	Alias    string `json:"alias"`
	Hostname string `json:"hostname,omitempty" jsonschema:"Direct IP or DNS name. Omit for a gateway tunnel."`
	User     string `json:"user"`
	Port     int    `json:"port,omitempty" jsonschema:"Direct SSH port (default 22)."`
	Client   string `json:"client,omitempty" jsonschema:"Porthole client for a private tunnel. Omit for direct SSH."`
	Tunnel   string `json:"tunnel,omitempty" jsonschema:"Private tunnel name (default ssh)."`
}

func (s *SQLite) SSHHosts(ctx context.Context, catalog string) ([]SSHHost, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT alias,hostname,login,port,client,tunnel FROM ssh_hosts WHERE catalog=? ORDER BY alias", catalog)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SSHHost{}
	for rows.Next() {
		var h SSHHost
		if err := rows.Scan(&h.Alias, &h.Hostname, &h.User, &h.Port, &h.Client, &h.Tunnel); err != nil {
			return nil, err
		}
		result = append(result, h)
	}
	return result, rows.Err()
}

func (s *SQLite) ChangeHost(ctx context.Context, catalog, op string, h SSHHost) error {
	var res sql.Result
	var err error
	switch op {
	case "add_host":
		res, err = s.db.ExecContext(ctx, `INSERT INTO ssh_hosts(catalog,alias,hostname,login,port,client,tunnel)
 SELECT ?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM ssh_hosts WHERE catalog=?)<200 ON CONFLICT DO NOTHING`, catalog, h.Alias, h.Hostname, h.User, h.Port, h.Client, h.Tunnel, catalog)
	case "update_host":
		res, err = s.db.ExecContext(ctx, "UPDATE ssh_hosts SET hostname=?,login=?,port=?,client=?,tunnel=? WHERE catalog=? AND alias=?", h.Hostname, h.User, h.Port, h.Client, h.Tunnel, catalog, h.Alias)
	case "delete_host":
		res, err = s.db.ExecContext(ctx, "DELETE FROM ssh_hosts WHERE catalog=? AND alias=?", catalog, h.Alias)
	default:
		return errors.New("unknown host operation")
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}
