// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package tokencmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/eto-a/porthole/internal/config"
)

func TestShareLifecycle(t *testing.T) {
	h := newHarness(t)
	h.cfg.SSHGateway.Listen = ":2222"
	h.mustRun("create", "--name", "home")
	run := func(args ...string) (string, error) {
		cmd := NewShare(func() (*config.Config, error) { return h.cfg, nil })
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	if _, err := run("home", "--expires", "0"); err == nil {
		t.Fatal("unlimited guest")
	}
	out, err := run("home", "--tunnel", "nas")
	if err != nil || !strings.Contains(out, "USER@nas-home") || !strings.Contains(out, "ph_") {
		t.Fatal("create failed", err)
	}
	id := strings.Fields(out)[1]
	out, err = run("list")
	if err != nil || !strings.Contains(out, id) || strings.Contains(out, "ph_") {
		t.Fatal("list failed", err)
	}
	if _, err = run("revoke", "home"); err == nil {
		t.Fatal("revoked owner")
	}
	if _, err = run("revoke", id); err != nil {
		t.Fatal(err)
	}
	if out, err = run("list"); err != nil || out != "" {
		t.Fatal("still listed", err)
	}
}
