// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/eto-a/porthole/internal/auth"
	"github.com/eto-a/porthole/internal/store"
)

type shareRequest struct {
	Alias   string `json:"alias"`
	Minutes int    `json:"minutes" jsonschema:"Access lifetime in minutes, 1 to 43200."`
}
type shareID struct {
	ID string `json:"id"`
}
type invitation struct {
	ID       string    `json:"id"`
	URL      string    `json:"one_time_url"`
	Command  string    `json:"ssh_command"`
	RedeemBy time.Time `json:"redeem_by"`
	Expires  time.Time `json:"expires"`
}
type grant struct {
	ID      string    `json:"id"`
	Alias   string    `json:"original_alias"`
	Status  string    `json:"status"`
	Expires time.Time `json:"expires"`
}
type grants struct {
	Shares []grant `json:"shares"`
}

func (b *builder) registerShares(spec func(string, string, string) toolSpec) {
	addTool(b, spec("share_host", "Create a sensitive single-use invitation for one delegated private tunnel. Never open it yourself. A separate SSH account is required.", "share"), nil, b.invite)
	addTool(b, spec("list_shares", "List pending and redeemed guest invitations in this catalog.", "share"), nil, func(ctx context.Context, _ struct{}) (grants, error) { return b.manageGrants(ctx, "") })
	addTool(b, spec("revoke_share", "Revoke a pending invitation or its redeemed guest token by invitation ID.", "share"), nil, func(ctx context.Context, in shareID) (ActionResult, error) {
		if in.ID == "" {
			return ActionResult{}, InvalidArgError("missing share ID")
		}
		_, err := b.manageGrants(ctx, in.ID)
		return ok("revoked"), err
	})
}

func (b *builder) invite(ctx context.Context, in shareRequest) (invitation, error) {
	cat, c, now := b.opts.Catalog, callerFrom(ctx), b.opts.Now().UTC()
	var empty invitation
	if !strings.HasPrefix(cat.URL, "https://") || in.Minutes < 1 || in.Minutes > 43200 {
		return empty, InvalidArgError("requires an HTTPS server URL and 1 to 43200 minutes")
	}
	hosts, err := cat.DB.SSHHosts(ctx, c.catalog)
	if err != nil {
		return empty, err
	}
	var h store.SSHHost
	for _, item := range hosts {
		if item.Alias == in.Alias {
			h = item
			break
		}
	}
	if h.Client == "" || cat.normalize(&h) != nil {
		return empty, InvalidArgError("requires a saved private tunnel")
	}
	// A catalog editor cannot grant access by simply changing the target name.
	var owner *store.Token
	for _, s := range c.scopes {
		p := strings.Split(s, ":")
		if len(p) != 3 || p[0] != "delegate" || p[2] != h.Tunnel {
			continue
		}
		t, err := cat.DB.GetToken(ctx, p[1])
		if err == nil && t.Name == h.Client && t.Usable(now) == nil && t.HasScope(auth.ScopeTunnelTCP) {
			owner = t
			break
		}
	}
	if owner == nil {
		return empty, InvalidArgError("missing delegation for this owner ID and tunnel")
	}
	tunnels, err := b.ops.Tunnels(ctx)
	if err != nil {
		return empty, err
	}
	found := false
	for _, t := range tunnels {
		if t.Client == h.Client && t.Name == h.Tunnel && t.Kind == "ssh" && t.Private {
			found = true
			break
		}
	}
	if !found {
		return empty, InvalidArgError("private SSH tunnel is offline or public")
	}
	exp := now.Add(time.Duration(in.Minutes) * time.Minute)
	for _, limit := range []*time.Time{c.expires, owner.ExpiresAt} {
		if limit != nil && limit.Before(exp) {
			exp = limit.UTC()
		}
	}
	deadline := now.Add(store.DefaultJoinTTL)
	if exp.Before(deadline) {
		deadline = exp
	}
	key, err := auth.Generate()
	if err != nil {
		return empty, err
	}
	jc := &store.JoinCode{
		ID: key.ID, CodeHash: key.Hash(), ClientName: "guest-" + key.ID, CreatedBy: c.actor, CreatedAt: now, ExpiresAt: deadline, TokenExpiresAt: &exp,
		Scopes: []string{auth.ShareScope(owner.ID, h.Tunnel), "origin:" + c.catalog + ":" + h.Alias},
	}
	if err := cat.DB.CreateJoinCode(ctx, jc); err != nil {
		return empty, err
	}
	return invitation{ID: key.ID, URL: strings.TrimRight(cat.URL, "/") + "/j/guest#" + key.JoinString(), Command: fmt.Sprintf("ssh -J token@%s:%d USER@%s", cat.Domain, cat.Port, gatewayTarget(h)), RedeemBy: deadline, Expires: exp}, nil
}

func (b *builder) manageGrants(ctx context.Context, id string) (grants, error) {
	db, c, now := b.opts.Catalog.DB, callerFrom(ctx), b.opts.Now()
	result := grants{Shares: []grant{}}
	codes, err := db.ListJoinCodes(ctx)
	if err != nil {
		return result, err
	}
	// Cancel unredeemed codes first, then look for the token that won a concurrent redemption.
	byName := map[string]*store.JoinCode{}
	for _, j := range codes {
		if len(j.Scopes) != 2 || !strings.HasPrefix(j.Scopes[1], "origin:"+c.catalog+":") || j.TokenExpiresAt == nil || j.RevokedAt != nil || !now.Before(*j.TokenExpiresAt) {
			continue
		}
		if id != "" {
			if j.ID != id {
				continue
			}
			if err := db.RevokeJoinCode(ctx, id, now); err != nil {
				return result, err
			}
		}
		byName[j.ClientName] = j
	}
	if id != "" && len(byName) == 0 {
		return result, store.ErrNotFound
	}
	tokens, err := db.ListTokens(ctx)
	if err != nil {
		return result, err
	}
	for _, t := range tokens {
		j := byName[t.Name]
		if j == nil || t.CreatedBy != j.CreatedBy || !slices.Equal(t.Scopes, j.Scopes) || t.Usable(now) != nil {
			continue
		}
		if id != "" {
			return result, db.RevokeToken(ctx, t.ID, now)
		}
		result.Shares = append(result.Shares, grant{j.ID, strings.Split(j.Scopes[1], ":")[2], "active", *j.TokenExpiresAt})
		delete(byName, t.Name)
	}
	for _, j := range byName {
		if j.Status(now) == "active" {
			result.Shares = append(result.Shares, grant{j.ID, strings.Split(j.Scopes[1], ":")[2], "pending", *j.TokenExpiresAt})
		}
	}
	return result, nil
}
