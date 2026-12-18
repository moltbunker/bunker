package main

import (
	"sync"
	"testing"
)

func TestProviderGateSeal(t *testing.T) {
	s := &providerSession{idle: make(chan struct{})}
	if s.enter() {
		t.Fatal("unready admission")
	}
	s.enable()
	if !s.enter() {
		t.Fatal("ready gate refused")
	}
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if s.enter() {
				defer s.leave()
			}
			s.seal()
			s.enable()
			if s.enter() {
				t.Error("reopened sealed provider")
			}
		})
	}
	wg.Wait()
	select {
	case <-s.idle:
		t.Fatal("sealed before active request joined")
	default:
	}
	s.leave()
	s.seal()
	select {
	case <-s.idle:
	default:
		t.Fatal("idle provider still waiting")
	}
}
