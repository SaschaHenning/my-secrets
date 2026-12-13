//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/SaschaHenning/my-secrets/internal/lockanchor"
	syncpkg "github.com/SaschaHenning/my-secrets/internal/sync"
)

type signalingRunner struct{ called chan struct{} }

func (runner signalingRunner) Run(
	context.Context, string, ...string,
) ([]byte, error) {
	select {
	case runner.called <- struct{}{}:
	default:
	}
	return []byte("main\n"), nil
}

func TestSyncPullWaitsForSharedReadLease(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	// A save that waited on the pull's own lease fails fast, not after 2m.
	t.Setenv(lockanchor.WaitTimeoutEnv, "2s")
	configPath := filepath.Join(t.TempDir(), "sync.json")
	cfg := &syncpkg.Config{Remotes: []syncpkg.StoreRemote{{
		Mount: "private", URL: "/remotes/private.git",
	}}}
	if err := syncpkg.Save(configPath, cfg); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	readRelease, err := lockanchor.AcquireShared(context.Background())
	if err != nil {
		t.Fatalf("acquire read lease: %v", err)
	}
	released := false
	defer func() {
		if !released {
			_ = readRelease()
		}
	}()

	runner := signalingRunner{called: make(chan struct{}, 1)}
	var audited []string
	done := make(chan error, 1)
	go func() {
		done <- runSyncPull(
			context.Background(), &bytes.Buffer{}, cfg, runner,
			func(_ context.Context, mount, result, _ string) {
				audited = append(audited, mount+":"+result)
			},
			func(cfg *syncpkg.Config) error { return syncpkg.Save(configPath, cfg) },
		)
	}()

	select {
	case <-runner.called:
		t.Fatal("pull touched the store while a read lease was held")
	case err := <-done:
		t.Fatalf("pull finished while a read lease was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	released = true
	if err := readRelease(); err != nil {
		t.Fatalf("release read lease: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pull after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pull did not run after the read lease was released")
	}
	if len(audited) != 1 || audited[0] != "private:ok" {
		t.Fatalf("audited=%v, want one ok row", audited)
	}
	stored, err := syncpkg.Load(configPath)
	if err != nil || stored.Remotes[0].LastSync.IsZero() {
		t.Fatalf("saved config = %+v, %v; want last sync recorded", stored, err)
	}
}
