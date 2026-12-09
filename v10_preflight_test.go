package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestV10PreflightVetoes(t *testing.T) {
	now, err := v10Clock()
	if err != nil {
		t.Fatal(err)
	}
	never := make(chan error)
	ready := make(chan error, 1)
	ready <- nil
	fault := errors.New("observer lost")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v10Await(ctx, now+int64(time.Second), func() error { t.Fatal("canceled turn checked watch"); return nil }, never); !errors.Is(err, context.Canceled) {
		t.Fatalf("stop behind slow job: %v", err)
	}
	if _, err := v10Await(context.Background(), now+int64(time.Second), func() error { return fault }, never); !errors.Is(err, fault) {
		t.Fatalf("fault behind slow job: %v", err)
	}
	polls := 0
	if _, err := v10Await(context.Background(), now+int64(time.Second), func() error {
		polls++
		if polls == 2 {
			return fault
		}
		return nil
	}, never); !errors.Is(err, fault) {
		t.Fatalf("watch was not revisited while worker was blocked: %v", err)
	}
	if _, err := v10Await(context.Background(), now-1, func() error { return nil }, ready); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("late result outranked deadline: %v", err)
	}
	if len(ready) != 1 {
		t.Fatal("late result should not be consumed")
	}
	checks := 0
	if _, err := v10Await(context.Background(), now+int64(time.Second), func() error {
		checks++
		if checks > 1 {
			return fault
		}
		return nil
	}, ready); !errors.Is(err, fault) {
		t.Fatalf("fault at result handoff lost: %v", err)
	}
}

func TestV10PinFailsBeforeTrustingELF(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "synthetic-image")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("synthetic image"); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ pin, message string }{
		{"", "missing build-time image pin"},
		{strings.Repeat("00", 32), "digest mismatch"},
	} {
		if err := v10Static(f, tt.pin); err == nil || !strings.Contains(err.Error(), tt.message) {
			t.Fatalf("pin=%q error=%v", tt.pin, err)
		}
	}
}
