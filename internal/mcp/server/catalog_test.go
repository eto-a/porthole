// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eto-a/porthole/internal/adminapi"
	"github.com/eto-a/porthole/internal/auth"
	"github.com/eto-a/porthole/internal/store"
)

func TestCatalogHTTP(t *testing.T) {
	ctx := ctxT(t)
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "porthole.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ops := newFakeOps()
	ops.tunnels = []adminapi.Tunnel{{Client: "home", Name: "nas", Kind: "ssh", Private: true}}
	key, err := auth.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err = db.CreateToken(ctx, &store.Token{ID: key.ID, Name: "home", Scopes: auth.DefaultScopes, SecretHash: key.Hash(), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cat := &Catalog{DB: db, Domain: "gw.example.org", Port: 2222, URL: "https://gw.example.org"}
	scopes := map[string][]string{
		"phone": {"catalog:me:write", "catalog:me:read", "catalog:me:share", "delegate:" + key.ID + ":nas"},
		"pc":    {"catalog:me:read", "catalog:me:share"},
		"other": {"catalog:them:read", "catalog:them:share"},
		"admin": {"admin:read"},
		"mixed": {"catalog:me:read", "catalog:them:write"},
	}
	handler, err := NewHTTPHandler(ops, Options{Catalog: cat, Audit: db}, HTTPOptions{Authenticate: func(_ context.Context, _, token string) (*store.Token, error) {
		return &store.Token{ID: token, Scopes: scopes[token]}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	phone, pc, other := httpSession(t, ts, "phone"), httpSession(t, ts, "pc"), httpSession(t, ts, "other")
	none := map[string]any{}
	host := store.SSHHost{Alias: "prod", Hostname: "192.0.2.1", User: "dev"}
	var ok ActionResult
	decode(t, call(t, phone, "add_host", host), &ok)
	if !call(t, phone, "add_host", host).IsError || !call(t, pc, "delete_host", hostAlias{"prod"}).IsError {
		t.Fatal("duplicate or unauthorized change")
	}
	host.Port = 2223
	decode(t, call(t, phone, "update_host", host), &ok)
	var conf sshFile
	decode(t, call(t, pc, "get_ssh_config", none), &conf)
	if !strings.Contains(conf.Config, "Port 2223") {
		t.Fatal(conf)
	}
	decode(t, call(t, other, "get_ssh_config", none), &conf)
	if conf.Config != "" {
		t.Fatal("cross catalog read")
	}
	for _, who := range []string{"mixed", "admin"} {
		if !call(t, httpSession(t, ts, who), "list_hosts", none).IsError {
			t.Fatal(who)
		}
	}
	for _, bad := range []string{"x\nProxyCommand id", "*.test", "-x", "foo%h", "bad host"} {
		host.Hostname = bad
		if !call(t, phone, "update_host", host).IsError {
			t.Fatal(bad)
		}
	}
	decode(t, call(t, phone, "delete_host", hostAlias{"prod"}), &ok)
	decode(t, call(t, phone, "add_host", store.SSHHost{Alias: "box", User: "guest", Client: "home", Tunnel: "nas"}), &ok)
	decode(t, call(t, pc, "get_ssh_config", none), &conf)
	if !strings.Contains(conf.Config, "ProxyJump token@gw.example.org:2222") {
		t.Fatal(conf)
	}
	req := shareRequest{"box", 30}
	if !call(t, pc, "share_host", req).IsError {
		t.Fatal("delegation missing")
	}
	for _, redeem := range []bool{false, true} {
		var invite invitation
		decode(t, call(t, phone, "share_host", req), &invite)
		_, raw, _ := strings.Cut(invite.URL, "#")
		code, err := auth.ParseJoin(raw)
		if err != nil {
			t.Fatal(err)
		}
		var guest *store.Token
		if redeem {
			guest, _, err = db.RedeemJoinCode(ctx, code.ID, code.Secret, time.Now())
			if err != nil || !guest.HasScope(auth.ShareScope(key.ID, "nas")) {
				t.Fatal(err)
			}
		}
		var grants grants
		decode(t, call(t, pc, "list_shares", none), &grants)
		if len(grants.Shares) != 1 || grants.Shares[0].ID != code.ID {
			t.Fatal(grants)
		}
		id := shareID{code.ID}
		if !call(t, other, "revoke_share", id).IsError {
			t.Fatal("cross catalog revoke")
		}
		decode(t, call(t, pc, "revoke_share", id), &ok)
		if redeem {
			tok, err := db.GetToken(ctx, guest.ID)
			if err != nil || tok.RevokedAt == nil {
				t.Fatal("still active")
			}
		} else if _, _, err := db.RedeemJoinCode(ctx, code.ID, code.Secret, time.Now()); err == nil {
			t.Fatal("still redeemable")
		}
	}
}
