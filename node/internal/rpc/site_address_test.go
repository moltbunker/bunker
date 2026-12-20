package rpc

import (
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/site"
	"google.golang.org/protobuf/proto"
)

func TestSiteAddressBinding(t *testing.T) {
	a := agentFixture()
	a.Routes = []string{"site"}
	a.SiteUrl = site.URL([32]byte(a.Owner), [32]byte(a.Id))
	if err := CheckAgent(a); err != nil {
		t.Fatal(err)
	}
	for label, change := range map[string]func(*v1.Agent){
		"owner":       func(x *v1.Agent) { x.Owner = agentPin(7) },
		"site":        func(x *v1.Agent) { x.Id = agentPin(7) },
		"path":        func(x *v1.Agent) { x.SiteUrl += "extra/" },
		"wrong route": func(x *v1.Agent) { x.Routes = []string{"ask"} },
		"extra route": func(x *v1.Agent) { x.Routes = []string{"site", "ask"} },
	} {
		bad := proto.Clone(a).(*v1.Agent)
		change(bad)
		if CheckAgent(bad) == nil {
			t.Errorf("accepted changed %s", label)
		}
	}
}
