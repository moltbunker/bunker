package site

import (
	"strings"
	"testing"
)

func TestSiteNameV1(t *testing.T) {
	var owner, agent [32]byte
	for i := range owner {
		owner[i] = byte(i)
		agent[i] = byte(32 + i)
	}
	want := "soft-tree-3ufiyy5ys2b4x2lsx7baebk4ukfvcmgpeso4p7tvflqftlg2ncbq.moltbunker.dev"
	if Host(owner, agent) != want || URL(owner, agent) != "https://"+want+"/" || strings.IndexByte(want, '.') != 62 {
		t.Fatal("the permanent address format changed")
	}
	for i := range agent {
		a, b := owner, agent
		a[i] ^= 1
		b[i] ^= 1
		if Host(a, agent) == want || Host(owner, b) == want {
			t.Fatal("address did not bind both complete IDs")
		}
	}
}
