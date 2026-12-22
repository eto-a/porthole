// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/eto-a/porthole/internal/auth"
	"github.com/eto-a/porthole/internal/store"
)

// Catalog is available only on authenticated HTTP backed by the server database.
type Catalog struct {
	DB     *store.SQLite
	Domain string
	Port   int
	URL    string
}

// Multiple devices may share the same catalog. An ambiguous token fails closed.
func catalogName(scopes []string) string {
	name := ""
	for _, s := range scopes {
		if strings.HasPrefix(s, "catalog:") {
			if !auth.ValidScope(s) {
				return ""
			}
			n := strings.Split(s, ":")[1]
			if name != "" && name != n {
				return ""
			}
			name = n
		}
	}
	return name
}

var (
	loginRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	labelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

func hostOK(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == ""
	}
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !labelRE.MatchString(part) {
			return false
		}
	}
	return true
}

func (cat *Catalog) normalize(h *store.SSHHost) error {
	if !auth.ValidName(h.Alias) || !loginRE.MatchString(h.User) {
		return InvalidArgError("invalid alias or SSH user")
	}
	if h.Port == 0 {
		h.Port = 22
	}
	if h.Client == "" {
		if h.Tunnel != "" || !hostOK(h.Hostname) || h.Port < 1 || h.Port > 65535 {
			return InvalidArgError("provide a direct hostname and port 1-65535 or a private client")
		}
		return nil
	}
	if h.Tunnel == "" {
		h.Tunnel = "ssh"
	}
	if !auth.ValidName(h.Client) || !auth.ValidName(h.Tunnel) || h.Hostname != "" || h.Port != 22 || len(h.Client)+len(h.Tunnel) > 62 {
		return InvalidArgError("invalid private tunnel, omit hostname and port")
	}
	if !hostOK(cat.Domain) || cat.Port <= 0 {
		return InvalidArgError("SSH gateway unavailable")
	}
	return nil
}

func gatewayTarget(h store.SSHHost) string {
	if h.Tunnel == "ssh" {
		return h.Client
	}
	return h.Tunnel + "-" + h.Client
}

type hostList struct {
	Hosts []store.SSHHost `json:"hosts"`
}
type sshFile struct {
	Config string `json:"config"`
}
type hostAlias struct {
	Alias string `json:"alias"`
}

func (cat *Catalog) render(hosts []store.SSHHost) (sshFile, error) {
	var out strings.Builder
	for _, h := range hosts {
		if err := cat.normalize(&h); err != nil {
			return sshFile{}, err
		}
		target := h.Hostname
		if h.Client != "" {
			target = gatewayTarget(h)
		}
		fmt.Fprintf(&out, "Host %s\n    HostName %s\n    User %s\n    Port %d\n", h.Alias, target, h.User, h.Port)
		if h.Client != "" {
			fmt.Fprintf(&out, "    ProxyJump token@%s:%d\n", cat.Domain, cat.Port)
		}
		out.WriteString("\n")
	}
	return sshFile{out.String()}, nil
}

func (b *builder) registerCatalog() {
	cat := b.opts.Catalog
	spec := func(name, desc, scope string) toolSpec {
		return toolSpec{name: name, desc: desc, scope: scope, toolset: ToolsetCatalog, mutating: scope != "read", destructive: name == "update_host" || name == "delete_host" || name == "revoke_share"}
	}
	addTool(b, spec("list_hosts", "List saved SSH hosts, including offline machines.", "read"), nil, func(ctx context.Context, _ struct{}) (hostList, error) {
		hs, err := cat.DB.SSHHosts(ctx, callerFrom(ctx).catalog)
		return hostList{hs}, err
	})
	addTool(b, spec("get_ssh_config", "Render a managed OpenSSH include file. Review changes before applying. Never overwrite the primary SSH config.", "read"), nil, func(ctx context.Context, _ struct{}) (sshFile, error) {
		hs, err := cat.DB.SSHHosts(ctx, callerFrom(ctx).catalog)
		if err != nil {
			return sshFile{}, err
		}
		return cat.render(hs)
	})
	for _, op := range []string{"add_host", "update_host"} {
		desc := "Add a new SSH alias. Use either hostname or client, never credentials."
		if op == "update_host" {
			desc = "Replace all fields of an existing SSH alias. This does not revoke shares."
		}
		addTool(b, spec(op, desc, "write"), nil, func(ctx context.Context, h store.SSHHost) (ActionResult, error) {
			if err := cat.normalize(&h); err != nil {
				return ActionResult{}, err
			}
			err := cat.DB.ChangeHost(ctx, callerFrom(ctx).catalog, op, h)
			if op == "add_host" && errors.Is(err, store.ErrNotFound) {
				return ActionResult{}, InvalidArgError("alias already exists or catalog full (200 hosts)")
			}
			return ok(op), err
		})
	}
	addTool(b, spec("delete_host", "Delete a saved alias. Does not revoke existing shares.", "write"), nil, func(ctx context.Context, a hostAlias) (ActionResult, error) {
		return ok("deleted"), cat.DB.ChangeHost(ctx, callerFrom(ctx).catalog, "delete_host", store.SSHHost{Alias: a.Alias})
	})
	b.registerShares(spec)
}
