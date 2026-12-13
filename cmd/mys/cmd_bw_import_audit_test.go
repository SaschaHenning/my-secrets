package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/SaschaHenning/my-secrets/internal/app"
	"github.com/SaschaHenning/my-secrets/internal/bw"
	"github.com/SaschaHenning/my-secrets/internal/store"
)

// auditBreakingStore closes the audit log during one decrypt, like a disk
// that fills up halfway through an import.
type auditBreakingStore struct {
	store.Interface
	a       *app.App
	breakAt string
}

func (s auditBreakingStore) Get(ctx context.Context, path string) (*store.Entry, error) {
	if path == s.breakAt {
		_ = s.a.Audit.Close()
	}
	return s.Interface.Get(ctx, path)
}

func TestRunBwImport_AuditLossStopsBeforeOverwrite(t *testing.T) {
	a := fakeApp(t,
		&store.Entry{Path: "jasp/changed", Org: "jasp", Kind: store.KindPassword,
			Username: "keep-user", Password: "old-pw-value"},
	)
	backing := a.Store
	a.Store = auditBreakingStore{Interface: backing, a: a, breakAt: "jasp/changed"}
	remote := mirrorItemJSON(t, "f1", &store.Entry{Path: "jasp/changed", Org: "jasp",
		Kind: store.KindPassword, Username: "keep-user", Password: "new-pw-value"})
	r := &stubBWRunner{Responses: map[string][]byte{
		"status":                   unlockedStatus,
		"sync":                     nil,
		"list folders":             []byte(`[{"id":"f1","name":"mys/jasp"}]`),
		"list items --folderid f1": remote,
	}}
	err := runBwImport(context.Background(), a, bw.NewClient(r), &bytes.Buffer{},
		&bytes.Buffer{}, &bytes.Buffer{},
		bwImportOptions{Session: "tok", Apply: true, Yes: true})
	if !errors.Is(err, app.ErrAuditWriteFailed) {
		t.Fatalf("runBwImport = %v, want ErrAuditWriteFailed", err)
	}
	got, err := backing.Get(context.Background(), "jasp/changed")
	if err != nil {
		t.Fatalf("store get: %v", err)
	}
	if got.Password != "old-pw-value" {
		t.Fatal("import overwrote an entry whose read was withheld")
	}
}
