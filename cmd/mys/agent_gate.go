package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/SaschaHenning/my-secrets/internal/app"
	"github.com/SaschaHenning/my-secrets/internal/audit"
	"github.com/SaschaHenning/my-secrets/internal/caller"
	"github.com/spf13/cobra"
)

var errDeclaredAgentCommand = errors.New(
	"MYS_AGENT is set: only `mys get` and `mys ls` may run")

// declaredAgentCommands check every path against the policy. All other
// commands either skip the policy (key backup, bw-*, recipient, sync,
// doctor, init) or open broader surfaces (mcp, web, add, rotate, rm).
var declaredAgentCommands = map[string]bool{
	"mys get": true,
	"mys ls":  true,
}

// refuseDeclaredAgent runs in the root PersistentPreRunE. Trap: cobra runs
// only the nearest PersistentPreRun, so a subcommand defining its own one
// would skip this gate (guarded by TestDeclaredAgentGateCoversEveryCommand).
// Any MYS_AGENT value counts, empty and unknown ones included.
func refuseDeclaredAgent(cmd *cobra.Command, requester string) error {
	if _, set := os.LookupEnv(caller.EnvAgent); !set ||
		declaredAgentCommands[cmd.CommandPath()] {
		return nil
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	writeAgentRefusedAudit(ctx, requester, cmd.CommandPath())
	return errDeclaredAgentCommand
}

// writeAgentRefusedAudit is best-effort: the refusal holds even when the
// audit DB cannot be opened.
func writeAgentRefusedAudit(ctx context.Context, requester, command string) {
	a, err := app.OpenAuditOnly()
	if err != nil {
		return
	}
	defer a.Close(ctx)
	d := caller.Identify(requester)
	detail, _ := json.Marshal(d)
	_, _ = a.Audit.Write(ctx, audit.Entry{
		Action:      audit.ActionAgentRefused,
		ActorKind:   string(d.Kind),
		ActorDetail: detail,
		Result:      audit.ResultDenied,
		Reason:      "command=" + command,
	})
}
