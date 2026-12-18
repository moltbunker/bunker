package main

import (
	"context"
	"encoding/hex"
	"encoding/json"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func showNodeReview(ctx context.Context, client pb.ControlClient, req *pb.StatusRequest, out *json.Encoder) error {
	review, err := client.GetNodeReview(ctx, req)
	if err != nil {
		return controlError(err)
	}
	return writeNodeReview(out, req.GetHeader().GetProfile(), review)
}

func writeNodeReview(out *json.Encoder, profile string, s *pb.NodeReview) error {
	if rpc.CheckNodeReview(s) != nil || s.Profile != profile {
		return errReply
	}
	type decision struct {
		Network    string `json:"network"`
		Agent      string `json:"agent"`
		Generation uint64 `json:"generation,string"`
		Digest     string `json:"digest"`
		Kind       string `json:"kind"`
	}
	type grant struct {
		Binding string `json:"binding"`
		State   string `json:"state"`
		Expires uint64 `json:"expires,string"`
	}
	releases := make([]decision, 0, len(s.Releases))
	grants := make([]grant, 0, len(s.Grants))
	for _, e := range s.Releases {
		releases = append(releases, decision{e.Network, hex.EncodeToString(e.Agent), e.Generation, hex.EncodeToString(e.Digest), e.Kind})
	}
	for _, g := range s.Grants {
		grants = append(grants, grant{g.Binding, g.State, g.Expires})
	}
	return emit(out, struct {
		Profile        string     `json:"profile"`
		Generation     uint64     `json:"generation,string"`
		NetworkEnabled bool       `json:"network_enabled"`
		Connections    uint32     `json:"connections"`
		Rejected       uint64     `json:"rejected,string"`
		Failed         uint64     `json:"failed,string"`
		PaperEnabled   bool       `json:"paper_enabled"`
		Strikes        uint32     `json:"strikes"`
		Quarantined    uint32     `json:"quarantined"`
		Agents         uint32     `json:"agents"`
		Releases       []decision `json:"releases"`
		Grants         []grant    `json:"grants"`
		Pending        uint32     `json:"pending"`
		Queued         uint32     `json:"queued"`
		Uncertain      uint32     `json:"uncertain"`
		Completed      uint32     `json:"completed"`
	}{
		s.Profile, s.Generation, s.NetworkEnabled, s.Connections, s.Rejected, s.Failed,
		s.PaperEnabled, s.Strikes, s.Quarantined, s.Agents, releases, grants,
		s.Pending, s.Queued, s.Uncertain, s.Completed,
	})
}
