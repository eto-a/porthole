// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package clientcmd

import (
	"errors"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/eto-a/porthole/internal/auth"
)

// Use an existing OpenSSH admin alias. No guest creation endpoint is published.
func newShareCmd() *cobra.Command {
	var via, tunnel string
	var expiry time.Duration
	run := func(cmd *cobra.Command, args []string) error {
		// ssh passes the remote command to a shell. Only pass validated labels
		// and a canonical duration, never raw user-supplied shell words.
		if !auth.ValidName(via) {
			return errors.New("use a DNS-label SSH alias for --via")
		}
		remote := []string{"-T", "-a", "--", via, "portholed", "share"}
		if cmd.Name() != "share" {
			remote = append(remote, cmd.Name())
		}
		for _, arg := range args {
			if !auth.ValidName(arg) {
				return errors.New("invalid client or share ID")
			}
			remote = append(remote, arg)
		}
		if cmd.Name() == "share" {
			if !auth.ValidName(tunnel) || expiry < time.Second || expiry > 720*time.Hour {
				return errors.New("invalid tunnel or expiry (1s to 720h)")
			}
			remote = append(remote, "--tunnel", tunnel, "--expires", expiry.String())
		}
		proc := exec.CommandContext(cmd.Context(), "ssh", remote...)
		proc.Stdout = cmd.OutOrStdout()
		proc.Stderr = cmd.ErrOrStderr()
		return proc.Run()
	}
	c := &cobra.Command{Use: "share CLIENT", Short: "Manage temporary private SSH access via an admin SSH alias", Args: cobra.ExactArgs(1), RunE: run}
	c.PersistentFlags().StringVar(&via, "via", "porthole-admin", "OpenSSH admin alias on the server")
	c.Flags().StringVar(&tunnel, "tunnel", "ssh", "private tunnel name")
	c.Flags().DurationVar(&expiry, "expires", 24*time.Hour, "guest lifetime")
	c.AddCommand(&cobra.Command{Use: "list", Short: "List shares", Args: cobra.NoArgs, RunE: run}, &cobra.Command{Use: "revoke ID", Short: "Revoke a share", Args: cobra.ExactArgs(1), RunE: run})
	return c
}
