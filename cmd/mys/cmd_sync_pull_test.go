//go:build darwin || linux

package main

import (
	"bytes"
	"context"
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
	cfg := &syncpkg.Config{Remotes: []syncpkg.StoreRemote{{
		Mount: "private", URL: "/remotes/private.git",
	}}}
	var audited []string
	saved := false
	done := make(chan error, 1)
	go func() {
		done <- runSyncPull(
			context.Background(), &bytes.Buffer{}, cfg, runner,
			func(_ context.Context, mount, result, _ string) {
				audited = append(audited, mount+":"+result)
			},
			func(*syncpkg.Config) error { saved = true; return nil },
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
	if !saved || len(audited) != 1 || audited[0] != "private:ok" {
		t.Fatalf("saved=%v audited=%v, want saved and one ok row", saved, audited)
	}
}
