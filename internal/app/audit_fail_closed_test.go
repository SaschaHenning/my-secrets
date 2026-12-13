package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SaschaHenning/my-secrets/internal/audit"
	"github.com/SaschaHenning/my-secrets/internal/caller"
)

// breakAudit closes the audit DB so every later write fails, like a full
// disk or a vanished audit file would.
func breakAudit(t *testing.T, a *App) {
	t.Helper()
	if err := a.Audit.Close(); err != nil {
		t.Fatalf("close audit: %v", err)
	}
}

func TestReadsWithholdResultWhenAuditWriteFails(t *testing.T) {
	entries := append(sampleEntries(), totpEntry("jasp/totp"))
	a, _ := appWithFake(t, "fullaccess", entries...)
	breakAudit(t, a)
	ctx := context.Background()

	e, err := a.Get(ctx, "jasp/github")
	if !errors.Is(err, ErrAuditWriteFailed) || e != nil {
		t.Fatalf("Get = %v, %v; want nil entry and ErrAuditWriteFailed", e, err)
	}
	code, err := a.GenerateTOTPDetails(ctx, "jasp/totp", time.Now())
	if !errors.Is(err, ErrAuditWriteFailed) || code.Code != "" {
		t.Fatalf("TOTP = %q, %v; want no code and ErrAuditWriteFailed", code.Code, err)
	}
	paths, err := a.List(ctx, "jasp")
	if !errors.Is(err, ErrAuditWriteFailed) || paths != nil {
		t.Fatalf("List = %v, %v; want nil and ErrAuditWriteFailed", paths, err)
	}
	inspected, err := a.Inspect(ctx, "jasp/aws")
	if !errors.Is(err, ErrAuditWriteFailed) || inspected != nil {
		t.Fatalf("Inspect = %v, %v; want nil and ErrAuditWriteFailed", inspected, err)
	}
	browsed, err := a.BrowseDetailed(ctx, "jasp")
	if !errors.Is(err, ErrAuditWriteFailed) || browsed != nil {
		t.Fatalf("BrowseDetailed = %d entries, %v; want nil and ErrAuditWriteFailed", len(browsed), err)
	}
	doctor, err := a.DoctorRotationEntries(ctx)
	if !errors.Is(err, ErrAuditWriteFailed) || doctor != nil {
		t.Fatalf("DoctorRotationEntries = %d entries, %v; want nil and ErrAuditWriteFailed", len(doctor), err)
	}
}

func TestReadsWithoutAuditLogFailClosed(t *testing.T) {
	a, _ := appWithFake(t, "fullaccess", sampleEntries()...)
	a.Audit = nil
	if e, err := a.Get(context.Background(), "jasp/github"); !errors.Is(err, ErrAuditWriteFailed) || e != nil {
		t.Fatalf("Get without audit log = %v, %v; want ErrAuditWriteFailed", e, err)
	}
}

func TestAuditReadErrorTextByCallerKind(t *testing.T) {
	a, _ := appWithFake(t, "fullaccess")
	breakAudit(t, a)
	ctx := context.Background()

	aiErr := a.auditRead(ctx, audit.ActionGet, "jasp/x", caller.Detail{Kind: caller.KindAI}, "r")
	if aiErr != ErrAuditWriteFailed {
		t.Fatalf("AI error = %v, want the bare sentinel", aiErr)
	}
	scriptErr := a.auditRead(ctx, audit.ActionGet, "jasp/x", caller.Detail{Kind: caller.KindScript}, "r")
	if scriptErr != ErrAuditWriteFailed {
		t.Fatalf("script error = %v, want the bare sentinel", scriptErr)
	}
	humanErr := a.auditRead(ctx, audit.ActionGet, "jasp/x", caller.Detail{Kind: caller.KindHuman}, "r")
	if !errors.Is(humanErr, ErrAuditWriteFailed) || humanErr == ErrAuditWriteFailed ||
		!strings.Contains(humanErr.Error(), "closed") {
		t.Fatalf("human error = %v, want the sentinel plus the cause", humanErr)
	}
}
