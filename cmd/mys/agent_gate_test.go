package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/SaschaHenning/my-secrets/internal/audit"
	"github.com/SaschaHenning/my-secrets/internal/caller"
	"github.com/SaschaHenning/my-secrets/internal/doctor"
	"github.com/spf13/cobra"
)

// isolateAgentTest keeps every store, key and audit path inside temp dirs.
func isolateAgentTest(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GNUPGHOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	t.Setenv("PASSWORD_STORE_DIR", filepath.Join(home, ".password-store"))
	return home
}

func auditRows(t *testing.T, home, action string) []audit.Entry {
	t.Helper()
	log, err := audit.Open(filepath.Join(home, ".local", "share", "my-secrets", "audit.sqlite"))
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer log.Close()
	rows, err := log.Tail(context.Background(), audit.Filter{Action: action, Limit: 50})
	if err != nil {
		t.Fatalf("tail audit: %v", err)
	}
	return rows
}

func TestDeclaredAgentGateCoversEveryCommand(t *testing.T) {
	root := rootCmd()
	var allowed []string
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if c != root && (c.PersistentPreRun != nil || c.PersistentPreRunE != nil) {
			t.Errorf("%s defines its own PersistentPreRun and would bypass the MYS_AGENT gate",
				c.CommandPath())
		}
		if c.Runnable() && declaredAgentCommands[c.CommandPath()] {
			allowed = append(allowed, c.CommandPath())
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	sort.Strings(allowed)
	if strings.Join(allowed, ",") != "mys get,mys ls" {
		t.Errorf("MYS_AGENT allowlist = %v, want [mys get mys ls]", allowed)
	}
}

func TestDeclaredAgentRefusesSensitiveCommands(t *testing.T) {
	home := isolateAgentTest(t)
	out := filepath.Join(home, "key.asc")
	cases := []struct {
		value string
		args  []string
	}{
		{"qwen", []string{"key", "backup", "--armored", "--out", out}},
		{"", []string{"key", "backup", "--armored", "--out", out}},
		{"gpt", []string{"key", "backup", "--armored", "--out", out}},
		{"qwen", []string{"bw-export", "--org", "congplan", "--out", out}},
		{"qwen", []string{"recipient", "list"}},
		{"qwen", []string{"sync", "push"}},
		{"qwen", []string{"doctor"}},
		{"qwen", []string{"mcp"}},
		{"qwen", []string{"web", "status"}},
		{"qwen", []string{"add", "congplan/x"}},
	}
	for _, tc := range cases {
		t.Setenv(caller.EnvAgent, tc.value)
		root := rootCmd()
		root.SetArgs(tc.args)
		root.SetIn(strings.NewReader(""))
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		if err := root.Execute(); !errors.Is(err, errDeclaredAgentCommand) {
			t.Errorf("MYS_AGENT=%q mys %v: want errDeclaredAgentCommand, got %v",
				tc.value, tc.args, err)
		}
	}

	rows := auditRows(t, home, audit.ActionAgentRefused)
	if len(rows) != len(cases) {
		t.Fatalf("want %d agent_refused rows, got %d", len(cases), len(rows))
	}
	for _, row := range rows {
		var d caller.Detail
		_ = json.Unmarshal(row.ActorDetail, &d)
		if row.ActorKind != "ai" || row.Result != audit.ResultDenied || !caller.IsDeclaredAgent(d.AgentLabel) {
			t.Errorf("refusal row %s: kind=%s result=%s label=%s", row.Reason, row.ActorKind, row.Result, d.AgentLabel)
		}
	}
}

func TestDeclaredAgentRefusalHidesUnknownRequester(t *testing.T) {
	home := isolateAgentTest(t)
	const token = "ghp_notARealTokenButShapedLikeOne1234"
	t.Setenv(caller.EnvAgent, "")
	root := rootCmd()
	root.SetArgs([]string{"--requester", token, "doctor"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); !errors.Is(err, errDeclaredAgentCommand) {
		t.Fatalf("want errDeclaredAgentCommand, got %v", err)
	}
	rows := auditRows(t, home, audit.ActionAgentRefused)
	if len(rows) != 1 {
		t.Fatalf("want 1 agent_refused row, got %d", len(rows))
	}
	if strings.Contains(string(rows[0].ActorDetail), token) {
		t.Errorf("requester value leaked into actor_detail: %s", rows[0].ActorDetail)
	}
}

func TestAuditDetailCarriesAgentLabelAtTop(t *testing.T) {
	home := isolateAgentTest(t)
	t.Setenv(caller.EnvAgent, caller.LabelQwen)
	ctx := context.Background()
	writeDoctorAudit(ctx, "", doctor.Report{})
	writeSkillInstallAudit(ctx, "", "user", filepath.Join(home, "skill"))
	for _, action := range []string{audit.ActionDoctor, audit.ActionSkillInstall} {
		rows := auditRows(t, home, action)
		if len(rows) != 1 {
			t.Fatalf("%s: want 1 row, got %d", action, len(rows))
		}
		var d caller.Detail
		_ = json.Unmarshal(rows[0].ActorDetail, &d)
		if d.AgentLabel != caller.LabelQwen {
			t.Errorf("%s: actor_detail.agent_label = %q, want qwen", action, d.AgentLabel)
		}
	}
}
