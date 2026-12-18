package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/testkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type authCase struct {
	server *auth
	ctx    context.Context
	clock  *testkit.Clock
}

func authSetup(t testing.TB) authCase {
	t.Helper()
	clock := testkit.NewClock(time.Unix(1_800_000_000, 0))
	keys := map[string]secret{}
	for _, name := range []string{"cli", "desktop"} {
		var key secret
		rand.Read(key[:])
		keys[name] = key
	}
	a := &auth{profile: "test-profile", generation: 17, now: clock.Now, keys: keys, active: make(map[[32]byte]grant)}
	t.Cleanup(a.clear)
	ctx := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: localPeer{uid: uint32(os.Geteuid()), connection: [16]byte{1}}})
	return authCase{server: a, ctx: ctx, clock: clock}
}

func (f authCase) header() *v1.Header {
	return &v1.Header{Major: rpc.Major, Profile: f.server.profile, RequestId: rand.Text()}
}

func (f authCase) issue(t testing.TB, role string) *v1.ChallengeResponse {
	t.Helper()
	req := &v1.ChallengeRequest{Header: f.header(), ClientId: role}
	res, err := f.server.challenge(f.ctx, req)
	if err != nil || len(res.Nonce) != 32 || res.Generation != f.server.generation || res.ExpiresAtUnix != uint64(f.clock.Now().Add(challengeTTL).Unix()) {
		t.Fatal("invalid challenge response")
	}
	want, err := challengeMAC(f.server.keys[role], req, res)
	if err != nil || !hmac.Equal(want, res.ServerProof) {
		t.Fatal("server proof mismatch")
	}
	return res
}

func (f authCase) sign(t testing.TB, role, method string, req rpc.ControlRequest) {
	t.Helper()
	res := f.issue(t, role)
	h := req.GetHeader()
	h.Nonce = bytes.Clone(res.Nonce)
	var err error
	h.Proof, err = requestMAC(f.server.keys[role], res.ServerProof, method, req)
	if err != nil {
		t.Fatal("create test proof")
	}
}

func TestAuthMethodScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		query := publicRequest("query")
		query.Header = f.header()
		query.Generation = f.server.generation
		pin := bytes.Repeat([]byte{1}, 32)
		placement := &v1.LockPlacementRequest{
			Header: f.header(), Generation: f.server.generation, DeploymentId: "dep-0123456789abcdef0123456789abcdef",
			ManifestYaml: []byte("plan"), PlanApproval: pin, ReleaseApproval: pin,
			Owner: pin, Agent: pin, ReleaseSha256: pin, ReleaseGeneration: 1, StartMs: 1, EndMs: 2,
		}
		for range 3 {
			placement.Members = append(placement.Members, &v1.PlacementTarget{Lease: "l", Job: "j", Provider: pin, Addresses: []string{"tcp"}})
		}
		for _, c := range []struct {
			method     string
			msg        rpc.ControlRequest
			privileged bool
		}{
			{v1.Control_GetStatus_FullMethodName, &v1.StatusRequest{Header: f.header()}, false},
			{v1.Control_GetProviderStatus_FullMethodName, &v1.StatusRequest{Header: f.header()}, false},
			{v1.Control_GetNodeReview_FullMethodName, &v1.StatusRequest{Header: f.header()}, true},
			{v1.Control_Watch_FullMethodName, &v1.WatchRequest{Header: f.header()}, false},
			{v1.Control_GetActivity_FullMethodName, &v1.StatusRequest{Header: f.header()}, false},
			{v1.Control_WatchActivity_FullMethodName, &v1.WatchRequest{Header: f.header()}, false},
			{v1.Control_Plan_FullMethodName, &v1.PlanRequest{Header: f.header()}, false},
			{v1.Control_Inspect_FullMethodName, &v1.InspectRequest{Header: f.header()}, false},
			{v1.Control_Approve_FullMethodName, &v1.ApprovalRequest{Header: f.header()}, true},
			{v1.Control_Deploy_FullMethodName, &v1.DeployRequest{Header: f.header()}, true},
			{v1.Control_LockPlacement_FullMethodName, placement, true},
			{v1.Control_ReservePlacement_FullMethodName, &v1.ReservePlacementRequest{Header: f.header(),
				Generation: f.server.generation, DeploymentId: placement.DeploymentId, SelectionSha256: pin}, true},
			{v1.Control_PrepareLaunch_FullMethodName, &v1.PrepareLaunchRequest{Header: f.header(),
				Generation: f.server.generation, DeploymentId: placement.DeploymentId, SelectionSha256: pin}, true},
			{v1.Control_CommitLaunch_FullMethodName, &v1.CommitLaunchRequest{Header: f.header(),
				Generation: f.server.generation, DeploymentId: placement.DeploymentId, SelectionSha256: pin,
				ActivationSha256: bytes.Repeat([]byte{2}, 32), ActivationApproval: []byte{3}}, true},
			{v1.Control_Cancel_FullMethodName, &v1.CancelRequest{Header: f.header()}, true},
			{v1.Control_Drain_FullMethodName, &v1.DrainRequest{Header: f.header()}, true},
			{v1.Control_Stop_FullMethodName, &v1.StopRequest{Header: f.header()}, true},
			{v1.Control_Invoke_FullMethodName, &v1.InvokeRequest{Header: f.header()}, true},
			{v1.Control_QueryPublic_FullMethodName, query, true},
			{v1.Control_GetAvailability_FullMethodName, &v1.AvailabilityRequest{Header: f.header(), Generation: f.server.generation}, true},
			{v1.Control_CancelInvocation_FullMethodName, &v1.CancelInvocationRequest{Header: f.header()}, true},
		} {
			f.sign(t, role, c.method, c.msg)
			g, err := f.server.authorize(f.ctx, c.method, c.msg)
			onlyLifecycle := c.method == v1.Control_Drain_FullMethodName || c.method == v1.Control_Stop_FullMethodName
			if (role == "desktop" && c.privileged) || (role == "lifecycle" && !onlyLifecycle) {
				if status.Code(err) != codes.PermissionDenied {
					t.Errorf("wrong scope result for %s", c.method)
				}
			} else if err != nil || g.role != role || g.caller == "" || g.caller == role {
				t.Errorf("valid %s method rejected", c.method)
			}
			if _, err := f.server.authorize(f.ctx, c.method, c.msg); status.Code(err) != codes.Unauthenticated {
				t.Fatal("reused nonce")
			}
		}
	}
	req := &v1.StatusRequest{Header: f.header()}
	f.sign(t, "cli", "/unsupported", req)
	if _, err := f.server.authorize(f.ctx, "/unsupported", req); err == nil {
		t.Fatal("unknown operation authorized")
	}
}

func TestAuthBindsMessageAndMethod(t *testing.T) {
	f := authSetup(t)
	const method = v1.Control_Plan_FullMethodName
	for name, change := range map[string]func(*v1.PlanRequest){
		"wrong profile": func(r *v1.PlanRequest) { r.Header.Profile = "other" },
		"wrong major":   func(r *v1.PlanRequest) { r.Header.Major++ },
		"request ID":    func(r *v1.PlanRequest) { r.Header.RequestId = rand.Text() },
		"body":          func(r *v1.PlanRequest) { r.ManifestYaml[0] ^= 1 },
		"missing nonce": func(r *v1.PlanRequest) { r.Header.Nonce = nil },
		"unknown nonce": func(r *v1.PlanRequest) { r.Header.Nonce[0] ^= 1 },
		"short proof":   func(r *v1.PlanRequest) { r.Header.Proof = r.Header.Proof[:31] },
		"bad proof":     func(r *v1.PlanRequest) { r.Header.Proof[0] ^= 1 },
		"missing proof": func(r *v1.PlanRequest) { r.Header.Proof = nil },
		"unknown field": func(r *v1.PlanRequest) { r.Header.ProtoReflect().SetUnknown([]byte{120, 1}) },
	} {
		t.Run(name, func(t *testing.T) {
			req := &v1.PlanRequest{Header: f.header(), ManifestYaml: []byte("synthetic")}
			f.sign(t, "cli", method, req)
			change(req)
			if _, err := f.server.authorize(f.ctx, method, req); status.Code(err) != codes.Unauthenticated {
				t.Fatal("accepted altered request")
			}
		})
	}
	// These two headers have identical protobuf types and field numbers.
	// Transplanting a status proof to a stop request still must fail.
	first := &v1.StatusRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_GetStatus_FullMethodName, first)
	if _, err := f.server.authorize(f.ctx, v1.Control_Stop_FullMethodName, &v1.StopRequest{Header: first.Header}); err == nil {
		t.Fatal("method substitution")
	}
	proof := f.issue(t, "cli")
	body := &v1.PlanRequest{Header: f.header()}
	body.Header.Nonce = proof.Nonce
	var err error
	body.Header.Proof, err = requestMAC(f.server.keys["desktop"], proof.ServerProof, method, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.authorize(f.ctx, method, body); err == nil {
		t.Fatal("wrong credential accepted")
	}
}

func TestAuthInvalidChallenges(t *testing.T) {
	f := authSetup(t)
	for _, req := range []*v1.ChallengeRequest{
		nil, {}, {Header: f.header()}, {Header: f.header(), ClientId: "admin"},
		{Header: &v1.Header{Major: 1, Profile: "other", RequestId: "id"}, ClientId: "cli"},
		{Header: &v1.Header{Major: 1, Profile: f.server.profile, RequestId: "id", Nonce: []byte{1}}, ClientId: "cli"},
		{Header: &v1.Header{Major: 1, Profile: f.server.profile, RequestId: "id", Proof: []byte{1}}, ClientId: "cli"},
	} {
		if got, err := f.server.challenge(f.ctx, req); got != nil || status.Code(err) != codes.Unauthenticated {
			t.Fatal("invalid challenge accepted")
		}
	}
	if len(f.server.active) != 0 {
		t.Fatal("invalid requests consumed capacity")
	}
}

func TestAuthPeerAndConnection(t *testing.T) {
	f := authSetup(t)
	uid := uint32(os.Geteuid())
	for name, ctx := range map[string]context.Context{
		"missing":            t.Context(),
		"nil peer":           peer.NewContext(t.Context(), nil),
		"missing auth info":  peer.NewContext(t.Context(), &peer.Peer{}),
		"missing connection": peer.NewContext(t.Context(), &peer.Peer{AuthInfo: localPeer{uid: uid}}),
		"different uid":      peer.NewContext(t.Context(), &peer.Peer{AuthInfo: localPeer{uid: uid ^ 1, connection: [16]byte{1}}}),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := f.server.challenge(ctx, &v1.ChallengeRequest{Header: f.header(), ClientId: "cli"}); got != nil || err == nil {
				t.Fatal("challenge without peer")
			}
			req := &v1.StopRequest{Header: f.header()}
			f.sign(t, "cli", v1.Control_Stop_FullMethodName, req)
			if _, err := f.server.authorize(ctx, v1.Control_Stop_FullMethodName, req); err == nil {
				t.Fatal("accepted missing or incorrect peer")
			}
		})
	}
	other := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: localPeer{uid: uid, connection: [16]byte{2}}})
	req := &v1.StopRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_Stop_FullMethodName, req)
	if _, err := f.server.authorize(other, v1.Control_Stop_FullMethodName, req); err == nil {
		t.Fatal("proof crossed connections")
	}
}

func TestAuthOneUseConcurrentAndRestart(t *testing.T) {
	f := authSetup(t)
	req := &v1.StatusRequest{Header: f.header()}
	const method = v1.Control_GetStatus_FullMethodName
	f.sign(t, "cli", method, req)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		msg := proto.Clone(req).(*v1.StatusRequest)
		wg.Go(func() {
			if _, err := f.server.authorize(f.ctx, method, msg); err == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("nonce was not single use")
	}
	unused := &v1.StatusRequest{Header: f.header()}
	f.sign(t, "cli", method, unused)
	next := authSetup(t)
	next.server.keys["cli"] = f.server.keys["cli"]
	next.server.generation++
	f.server.clear()
	for _, a := range []*auth{f.server, next.server} {
		if _, err := a.authorize(f.ctx, method, unused); err == nil {
			t.Fatal("stale proof accepted after restart")
		}
	}
}

func TestAuthExpiryAndCapacity(t *testing.T) {
	f := authSetup(t)
	req := &v1.StatusRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_GetStatus_FullMethodName, req)
	for range 127 {
		f.issue(t, "desktop")
	}
	if _, err := f.server.challenge(f.ctx, &v1.ChallengeRequest{Header: f.header(), ClientId: "cli"}); status.Code(err) != codes.ResourceExhausted {
		t.Fatal("challenge capacity unbounded")
	}
	f.clock.Advance(challengeTTL)
	if _, err := f.server.authorize(f.ctx, v1.Control_GetStatus_FullMethodName, req); err == nil {
		t.Fatal("accepted proof at exclusive expiry")
	}
	f.issue(t, "cli")
	if len(f.server.active) != 1 {
		t.Fatal("expired challenges retained")
	}
}

func TestAuthPrecancelled(t *testing.T) {
	f := authSetup(t)
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := f.server.challenge(ctx, &v1.ChallengeRequest{Header: f.header(), ClientId: "cli"}); err == nil || len(f.server.active) != 0 {
		t.Error("cancelled challenge reserved capacity")
	}
	req := &v1.StopRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_Stop_FullMethodName, req)
	if _, err := f.server.authorize(ctx, v1.Control_Stop_FullMethodName, req); err == nil {
		t.Error("cancelled operation authorized")
	}
}

func TestAuthRejectsClockRollbackAndFractionalExpiry(t *testing.T) {
	const method = v1.Control_GetStatus_FullMethodName
	for _, tc := range []struct {
		delta time.Duration
		valid bool
	}{
		{-time.Nanosecond, false},
		{challengeTTL - time.Second, true},
		{challengeTTL - 500*time.Millisecond, false},
	} {
		f := authSetup(t)
		f.clock.Advance(500 * time.Millisecond)
		req := &v1.StatusRequest{Header: f.header()}
		f.sign(t, "cli", method, req)
		f.clock.Advance(tc.delta)
		if _, err := f.server.authorize(f.ctx, method, req); (err == nil) != tc.valid {
			t.Error("wrong time window", tc.delta)
		}
	}
}

// Substitute only the untrusted transport response to exercise the real
// client's verification before it creates a one-use request proof.
type challengeTransport struct {
	v1.ControlClient
	reply func(*v1.ChallengeRequest) *v1.ChallengeResponse
}

func (c challengeTransport) Challenge(_ context.Context, req *v1.ChallengeRequest, _ ...grpc.CallOption) (*v1.ChallengeResponse, error) {
	return c.reply(req), nil
}

func TestAuthClientRefusesAlteredChallenge(t *testing.T) {
	ep := privateEndpoint(t)
	key, err := ep.key("cli", true)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*v1.ChallengeResponse){
		"valid":         func(*v1.ChallengeResponse) {},
		"generation":    func(r *v1.ChallengeResponse) { r.Generation++ },
		"expired":       func(r *v1.ChallengeResponse) { r.ExpiresAtUnix = 1 },
		"nonce":         func(r *v1.ChallengeResponse) { r.Nonce[0] ^= 1 },
		"missing proof": func(r *v1.ChallengeResponse) { r.ServerProof = nil },
		"wrong proof":   func(r *v1.ChallengeResponse) { r.ServerProof[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			c := Client{ep: ep, role: "cli", ControlClient: challengeTransport{reply: func(req *v1.ChallengeRequest) *v1.ChallengeResponse {
				res := &v1.ChallengeResponse{Nonce: make([]byte, 32), Generation: 17, ExpiresAtUnix: uint64(time.Now().Add(10 * time.Second).Unix())}
				rand.Read(res.Nonce)
				proof, err := challengeMAC(key, req, res)
				if err != nil {
					t.Fatal(err)
				}
				res.ServerProof = proof
				mutate(res)
				return res
			}}}
			req := &v1.StatusRequest{Header: c.Header("id")}
			got, err := c.authenticated(t.Context(), v1.Control_GetStatus_FullMethodName, req)
			if name == "valid" {
				if err != nil || got == nil || len(got.GetHeader().Proof) != 32 || req.Header.Proof != nil || req.Header.Nonce != nil {
					t.Fatal("did not authenticate a clean copy")
				}
			} else if err == nil || got != nil {
				t.Fatal("signed after invalid challenge")
			}
		})
	}
}
