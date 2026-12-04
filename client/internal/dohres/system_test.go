package dohres

import (
	"context"
	"errors"
	"testing"
	"time"
)

// 端末の引き方が通るときは、決め打ちの問い合わせ先へ回らない。
func TestSystemLookupIsPreferred(t *testing.T) {
	f := &fakeDNS{}
	r, _ := newTestResolver(t, f, time.Second)
	r.systemFirst = true
	r.system = func(ctx context.Context, host string) (string, error) {
		return "198.51.100.9", nil
	}
	ip, err := r.Resolve(context.Background(), "nct.example.jp")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if ip != "198.51.100.9" {
		t.Fatalf("ip = %q", ip)
	}
	if hits := f.hits.Load(); hits != 0 {
		t.Fatalf("DoH was asked %d times", hits)
	}
}

// 端末の引き方が通らないときは、決め打ちの問い合わせ先へ回る。
func TestSystemLookupFallsBackToDoH(t *testing.T) {
	f := &fakeDNS{}
	r, _ := newTestResolver(t, f, time.Second)
	r.systemFirst = true
	r.system = func(ctx context.Context, host string) (string, error) {
		return "", errors.New("no answer")
	}
	ip, err := r.Resolve(context.Background(), "nct.example.jp")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if ip != "203.0.113.7" {
		t.Fatalf("ip = %q", ip)
	}
	if hits := f.hits.Load(); hits != 1 {
		t.Fatalf("DoH hits = %d", hits)
	}
}
