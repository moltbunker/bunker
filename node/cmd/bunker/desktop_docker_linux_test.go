//go:build integration && linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const desktopLabProfile = "/lab/owner"

type desktopLabRequest struct {
	Role   string `json:"role"`
	Method string `json:"method"`
	Data   []byte `json:"data"`
}

type desktopLabOwner struct {
	profile            string
	component, receipt [32]byte
	public             ed25519.PublicKey
	key                ed25519.PrivateKey
	draft              *pb.PreparedAgent
	signed             []byte
}

func desktopShift(t *testing.T, agents []*pb.Agent, component [32]byte) *pb.Agent {
	t.Helper()
	if len(agents) != 1 || agents[0].Name != "shift" || !bytes.Equal(agents[0].Component, component[:]) ||
		len(agents[0].Id) != 32 || len(agents[0].Release) != 32 || len(agents[0].Activation) != 32 {
		t.Fatal("expected one activated shift deployment")
	}
	return agents[0]
}

// TestDesktopTransport carries the app's protobuf calls over private docker
// exec stdio. The daemon checks the actual roles on its Unix socket. Linux
// has no native Mac approval window, so a disposable owner signs only the
// reviewed shift build inside this process. No secret crosses the pipe.
func TestDesktopTransport(t *testing.T) {
	if os.Getenv("BUNKER_TEST_DESKTOP") != "1" {
		t.Skip("requires disposable desktop fleet")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()
	client, err := api.Dial(ctx, desktopLabProfile, "desktop")
	if err != nil {
		t.Fatal("desktop role unavailable")
	}
	list, err := client.ListAgents(ctx, &pb.StatusRequest{Header: client.Header("")})
	client.Close()
	if err != nil {
		t.Fatal("cannot read the desktop profile")
	}
	component, err := os.ReadFile("/lab/build/agent.wasm")
	if err != nil {
		t.Fatal("missing test component")
	}
	receipt, err := os.ReadFile("/lab/build/receipt.json")
	if err != nil {
		t.Fatal("missing test receipt")
	}
	owner := desktopLabOwner{profile: list.Profile, component: sha256.Sum256(component), receipt: sha256.Sum256(receipt)}
	if _, err := os.Stat("/lab/desktop-restarted"); err == nil {
		// Resume only the activated build. The first process took its
		// release signing key with it, and refunds need only the wallet.
		owner.draft = &pb.PreparedAgent{Agent: desktopShift(t, list.Agents, owner.component)}
	} else {
		if !os.IsNotExist(err) || len(list.Agents) != 0 {
			t.Fatal("expected an empty desktop profile")
		}
		owner.public, owner.key, err = ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal("test owner unavailable")
		}
		defer clear(owner.key)
	}
	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(map[string]string{"profile": list.Profile, "generation": fmt.Sprint(list.Generation), "component": buildHex(owner.component), "receipt": buildHex(owner.receipt)}); err != nil {
		t.Fatal("cannot start transport")
	}
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(make([]byte, 4096), 64<<10)
	for lines.Scan() {
		var request desktopLabRequest
		d := json.NewDecoder(bytes.NewReader(lines.Bytes()))
		d.DisallowUnknownFields()
		if d.Decode(&request) != nil || d.Decode(new(any)) != io.EOF {
			t.Fatal("bad transport envelope")
		}
		call, done := context.WithTimeout(ctx, 45*time.Second)
		result, err := owner.dispatch(call, request)
		done()
		clear(request.Data)
		if err != nil {
			if out.Encode(map[string]string{"error": status.Code(err).String()}) != nil {
				t.Fatal("cannot send control refusal")
			}
			continue
		}
		raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(result)
		if err != nil || out.Encode(map[string][]byte{"data": raw}) != nil {
			t.Fatal("cannot send control response")
		}
	}
	if lines.Err() != nil {
		t.Fatal("desktop control input failed")
	}
}

var desktopLabRefused = status.Error(codes.InvalidArgument, "fixture request refused")

func (o *desktopLabOwner) dispatch(ctx context.Context, r desktopLabRequest) (proto.Message, error) {
	var q rpc.ControlRequest
	switch r.Method {
	case "LocalPayment":
		q = &pb.LocalPaymentRequest{}
	case "ListAgents":
		q = &pb.StatusRequest{}
	case "GetDeploymentTerms":
		q = &pb.DeploymentTermsRequest{}
	case "OpenOwner":
		q = &pb.OpenOwnerRequest{}
	case "PrepareAgent":
		q = &pb.PrepareAgentRequest{}
	case "ApproveAgentRelease", "ApproveAgentActivation":
		q = &pb.OwnerAgentRequest{}
	case "ProveAgent":
		q = &pb.AgentRequest{}
	case "ChangeAgent":
		q = &pb.ChangeAgentRequest{}
	case "QueryAgent":
		q = &pb.QueryAgentRequest{}
	default:
		return nil, desktopLabRefused
	}
	if r.Role != "lifecycle" && r.Role != "desktop" || rpc.DecodeControl(r.Data, q) != nil || q.GetHeader().Profile != o.profile || len(q.GetHeader().Nonce) != 0 || len(q.GetHeader().Proof) != 0 {
		return nil, desktopLabRefused
	}
	if target, ok := q.(rpc.AgentTarget); ok && len(target.GetAgent()) > 0 {
		if o.draft == nil || !bytes.Equal(o.draft.Agent.Id, target.GetAgent()) || !bytes.Equal(o.draft.Agent.Release, target.GetRelease()) {
			return nil, desktopLabRefused
		}
	}
	c, err := api.Dial(ctx, desktopLabProfile, r.Role)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "local role unavailable")
	}
	defer c.Close()
	h := c.Header(q.GetHeader().RequestId)
	switch req := q.(type) {
	case *pb.LocalPaymentRequest:
		req.Header = h
		return c.LocalPayment(ctx, req)
	case *pb.StatusRequest:
		req.Header = h
		return c.ListAgents(ctx, req)
	case *pb.DeploymentTermsRequest:
		req.Header = h
		return c.GetDeploymentTerms(ctx, req)
	case *pb.OpenOwnerRequest:
		if r.Role != "lifecycle" || o.key == nil {
			return nil, desktopLabRefused
		}
		return &pb.OwnerReply{RequestId: h.RequestId, Owner: o.public}, nil
	case *pb.PrepareAgentRequest:
		req.Header = h
		if o.key == nil || req.BuildDir != "/lab/build" || req.Name != "shift" || req.Placement != pb.PrepareAgentRequest_PLACEMENT_NODES || req.Source != "" || string(req.Input) != "xyz" || !bytes.Equal(req.Owner, o.public) || !bytes.Equal(req.Component, o.component[:]) || !bytes.Equal(req.Receipt, o.receipt[:]) {
			return nil, desktopLabRefused
		}
		draft, err := c.PrepareAgent(ctx, req)
		if err != nil {
			return nil, err
		}
		if rpc.CheckPreparedAgent(req, draft) != nil || draft.Agent.ExpiresUnix-draft.Agent.CreatedUnix != uint64(req.Seconds) {
			return nil, desktopLabRefused
		}
		o.draft = draft
		return draft, nil
	case *pb.OwnerAgentRequest:
		req.Header = h
		if r.Role != "lifecycle" || o.key == nil || o.draft == nil || !bytes.Equal(req.Owner, o.public) {
			return nil, desktopLabRefused
		}
		return o.approve(ctx, c, req, r.Method == "ApproveAgentActivation")
	case *pb.AgentRequest:
		req.Header = h
		return c.ProveAgent(ctx, req)
	case *pb.ChangeAgentRequest:
		req.Header = h
		switch req.Change {
		case pb.ChangeAgentRequest_CHANGE_STOP, pb.ChangeAgentRequest_CHANGE_START, pb.ChangeAgentRequest_CHANGE_REMOVE:
			return c.ChangeAgent(ctx, req)
		}
	case *pb.QueryAgentRequest:
		req.Header = h
		if req.Route != "shift" || string(req.Input) != "xyz" {
			return nil, desktopLabRefused
		}
		answer, err := c.QueryAgent(ctx, req)
		if err != nil {
			return nil, err
		}
		if string(answer.Reply) != "abc" {
			return nil, desktopLabRefused
		}
		return answer, nil
	}
	return nil, desktopLabRefused
}

func (o *desktopLabOwner) approve(ctx context.Context, c *api.Client, q *pb.OwnerAgentRequest, activate bool) (*pb.AgentReply, error) {
	payload := o.draft.ReleasePayload
	release := sha256.Sum256(payload)
	r, err := records.DecodeUnsigned[wasmapp.Release](payload)
	if err != nil || !bytes.Equal(q.Release, release[:]) || !bytes.Equal(q.Agent, r.Agent[:]) || !bytes.Equal(r.Owner[:], o.public) || r.Component != o.component || r.Receipt != o.receipt || string(r.Probe) != "xyz" || r.Expected != sha256.Sum256([]byte("abc")) || len(r.Routes) != 1 || r.Routes[0] != "shift" || len(r.Spares) != 3 {
		return nil, desktopLabRefused
	}
	expected, err := r.Payload(time.Now())
	if err != nil || !bytes.Equal(expected, payload) {
		return nil, desktopLabRefused
	}
	call := &pb.SignedAgentRequest{Header: q.Header, Agent: q.Agent, Release: q.Release}
	if !activate {
		if !bytes.Equal(q.Decision, o.component[:]) {
			return nil, desktopLabRefused
		}
		signed, err := records.Seal(o.key, payload)
		if err != nil {
			return nil, desktopLabRefused
		}
		if _, err := wasmapp.VerifyRelease(signed, r.Owner, release, time.Now()); err != nil {
			return nil, desktopLabRefused
		}
		call.Approval = signed
		reply, err := c.EnrollAgent(ctx, call)
		if err == nil {
			o.signed = signed
		}
		return reply, err
	}
	if len(o.signed) == 0 {
		return nil, desktopLabRefused
	}
	proof, err := c.ProveAgent(ctx, &pb.AgentRequest{Header: c.Header(""), Agent: q.Agent, Release: q.Release})
	if err != nil {
		return nil, err
	}
	activation, err := r.Activation(time.Now())
	digest := sha256.Sum256(activation)
	if err != nil || !bytes.Equal(q.Decision, digest[:]) || !bytes.Equal(proof.Activation, digest[:]) || r.VerifyEvidence(o.signed, proof.Evidence, digest, time.Now()) != nil {
		return nil, desktopLabRefused
	}
	call.Approval, err = records.Seal(o.key, activation)
	if err != nil || r.VerifyActivation(call.Approval, digest, time.Now()) != nil {
		return nil, desktopLabRefused
	}
	reply, err := c.ActivateAgent(ctx, call)
	if err != nil {
		return nil, err
	}
	public, err := json.Marshal(checkerRequest{Owner: buildHex(r.Owner), Agent: buildHex(r.Agent), Release: buildHex(release),
		Signed: hex.EncodeToString(o.signed), Approval: hex.EncodeToString(call.Approval)})
	if err != nil || os.WriteFile("/lab/checker-request.tmp", public, 0600) != nil || os.Rename("/lab/checker-request.tmp", "/lab/checker-request") != nil {
		return nil, status.Error(codes.Internal, "fixture checker handoff")
	}
	return reply, nil
}
