// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package tokencmd

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/eto-a/porthole/internal/auth"
	"github.com/eto-a/porthole/internal/config"
	"github.com/eto-a/porthole/internal/store"
)

// NewShare uses the same local administrator boundary as token create.
func NewShare(load func() (*config.Config, error)) *cobra.Command {
	e := env{load: load, now: time.Now}
	var tunnel, expires string
	cmd := &cobra.Command{Use: "share CLIENT", Short: "Grant temporary gateway access to one private SSH tunnel", Args: cobra.ExactArgs(1)}
	cmd.Flags().StringVar(&tunnel, "tunnel", "ssh", "private tunnel name")
	cmd.Flags().StringVar(&expires, "expires", "24h", "guest lifetime, up to 30d")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		name := args[0]
		d, err := parseExpires(expires)
		if err != nil || d < time.Second || d > 30*24*time.Hour {
			return errors.New("expiry must be between 1s and 30d")
		}
		if !auth.ValidName(name) || !auth.ValidName(tunnel) {
			return errors.New("invalid client or tunnel name")
		}
		cfg, st, ctx, cancel, err := e.open(cmd)
		if err != nil {
			return err
		}
		defer cancel()
		defer st.Close()
		if !cfg.SSHGateway.Enabled() {
			return errors.New("SSH gateway disabled")
		}
		all, err := st.ListTokens(ctx)
		if err != nil {
			return err
		}
		now := e.now()
		for _, owner := range all {
			if owner.Name != name || owner.Usable(now) != nil || !owner.HasScope(auth.ScopeTunnelTCP) {
				continue
			}
			exp := now.Add(d)
			if owner.ExpiresAt != nil && owner.ExpiresAt.Before(exp) {
				exp = *owner.ExpiresAt
			}
			key, err := auth.Generate()
			if err != nil {
				return err
			}
			rec := &store.Token{ID: key.ID, Name: "guest-" + key.ID, SecretHash: key.Hash(), Last4: key.Last4(), Scopes: []string{auth.ShareScope(owner.ID, tunnel)}, CreatedAt: now, ExpiresAt: &exp}
			if err := st.CreateToken(ctx, rec); err != nil {
				return err
			}
			e.audit(cmd, st, "share.create", key.ID, map[string]any{"client": name, "tunnel": tunnel, "expires_at": exp.UTC()})
			target := name
			if tunnel != "ssh" {
				target = tunnel + "-" + name
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "ID: %s  Expires: %s\nRequires a private tunnel and a separate target login. Replace USER.\nssh -J token@%s:%d USER@%s\nGateway password (shown once): %s\n", key.ID, exp.UTC().Format(time.RFC3339), cfg.Domain, cfg.SSHGateway.Port(), target, key.String())
			return err
		}
		return errors.New("no active SSH-capable client with this name")
	}
	cmd.AddCommand(&cobra.Command{Use: "list", Short: "List unexpired shares", Args: cobra.NoArgs, RunE: e.manageShare}, &cobra.Command{Use: "revoke ID", Short: "Revoke one guest by ID", Args: cobra.ExactArgs(1), RunE: e.manageShare})
	return cmd
}

func (e *env) manageShare(cmd *cobra.Command, args []string) error {
	_, st, ctx, cancel, err := e.open(cmd)
	if err != nil {
		return err
	}
	defer cancel()
	defer st.Close()
	all, err := st.ListTokens(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, t := range all {
		names[t.ID] = t.Name
	}
	for _, t := range all {
		if len(t.Scopes) != 1 || t.Name != "guest-"+t.ID || t.ExpiresAt == nil || t.Usable(e.now()) != nil {
			continue
		}
		parts := strings.Split(t.Scopes[0], ":")
		if len(parts) != 3 || parts[0] != "share" {
			continue
		}
		if len(args) == 0 {
			cmd.Printf("%s  %s/%s  %s\n", t.ID, names[parts[1]], parts[2], t.ExpiresAt.UTC().Format(time.RFC3339))
			continue
		}
		if args[0] != t.ID {
			continue
		}
		if err := st.RevokeToken(ctx, t.ID, e.now()); err != nil {
			return err
		}
		e.audit(cmd, st, "share.revoke", t.ID, map[string]any{})
		cmd.Println("Revoked", t.ID)
		return nil
	}
	if len(args) > 0 {
		return errors.New("active share ID not found")
	}
	return nil
}
