package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"sync"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const challengeTTL = 15 * time.Second

var denied = status.Error(codes.Unauthenticated, "control authorization denied")

type grant struct {
	caller     string
	role       string
	connection [16]byte
	deadline   time.Time
	proof      []byte
	issued     time.Time
}

func (g grant) valid(now time.Time) bool {
	return !now.Before(g.issued) && now.UnixNano() >= g.issued.UnixNano() && now.Before(g.deadline) && now.Unix() < g.deadline.Unix()
}

type auth struct {
	providerControl, providerControlOnly bool
	readerOnly, paperOnly                bool
	walletOnly                           bool
	desktopAvailability                  bool
	desktopReview                        bool
	desktopPaper                         bool
	profile                              string
	generation                           uint64
	now                                  func() time.Time
	keys                                 map[string]secret
	mu                                   sync.Mutex
	active                               map[[32]byte]grant
}

func (a *auth) clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.keys)
	clear(a.active)
}

func osPeer(ctx context.Context) (localPeer, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return localPeer{}, denied
	}
	info, ok := p.AuthInfo.(localPeer)
	if !ok || info.uid != uint32(os.Geteuid()) || info.connection == ([16]byte{}) {
		return localPeer{}, denied
	}
	return info, nil
}
func mac(key secret, domain string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte(domain))
	for _, part := range parts {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		h.Write(part)
	}
	return h.Sum(nil)
}
func challengeMAC(k secret, req *v1.ChallengeRequest, res *v1.ChallengeResponse) ([]byte, error) {
	marshal := proto.MarshalOptions{Deterministic: true}
	request, err := marshal.Marshal(req)
	if err != nil {
		return nil, denied
	}
	reply, err := marshal.Marshal(&v1.ChallengeResponse{Nonce: res.Nonce, Generation: res.Generation, ExpiresAtUnix: res.ExpiresAtUnix})
	if err != nil {
		return nil, denied
	}
	return mac(k, "bunker/control/challenge/v1", request, reply), nil
}
func requestMAC(k secret, proof []byte, method string, req rpc.ControlRequest) ([]byte, error) {
	msg := proto.Clone(req).(rpc.ControlRequest)
	msg.GetHeader().Proof = nil
	b, err := (proto.MarshalOptions{Deterministic: true}).Marshal(msg)
	if err != nil {
		return nil, denied
	}
	return mac(k, "bunker/control/request/v1", []byte(method), proof, b), nil
}

func credentialCaller(role string, key secret) string {
	fingerprint := sha256.Sum256(key[:])
	return role + "-" + hex.EncodeToString(fingerprint[:])
}

func (a *auth) challenge(ctx context.Context, req *v1.ChallengeRequest) (*v1.ChallengeResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := osPeer(ctx)
	if err != nil || rpc.CheckRequest(req) != nil || req.Header.Profile != a.profile || len(req.Header.Proof)+len(req.Header.Nonce) != 0 {
		return nil, denied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key, ok := a.keys[req.ClientId]
	if !ok {
		return nil, denied
	}
	now := a.now()
	for id, g := range a.active {
		if !g.valid(now) {
			delete(a.active, id)
		}
	}
	if len(a.active) >= 128 {
		return nil, status.Error(codes.ResourceExhausted, "control challenge capacity reached")
	}
	var token [32]byte
	rand.Read(token[:])
	// Preserve the monotonic component when aligning the wire expiry.
	end := now.Add(challengeTTL - time.Duration(now.Nanosecond()))
	res := &v1.ChallengeResponse{Nonce: token[:], Generation: a.generation, ExpiresAtUnix: uint64(end.Unix())}
	res.ServerProof, err = challengeMAC(key, req, res)
	if err != nil {
		return nil, denied
	}
	a.active[token] = grant{caller: credentialCaller(req.ClientId, key), role: req.ClientId, connection: p.connection, deadline: end, proof: res.ServerProof, issued: now}
	return res, nil
}

func (a *auth) authorize(ctx context.Context, method string, req rpc.ControlRequest) (grant, error) {
	if err := ctx.Err(); err != nil {
		return grant{}, err
	}
	p, err := osPeer(ctx)
	if err != nil || rpc.CheckRequest(req) != nil {
		return grant{}, denied
	}
	h := req.GetHeader()
	if h.Profile != a.profile || len(h.Nonce) != 32 || len(h.Proof) != sha256.Size {
		return grant{}, denied
	}
	token := [32]byte(h.Nonce)
	a.mu.Lock()
	g, ok := a.active[token]
	key := a.keys[g.role]
	delete(a.active, token)
	a.mu.Unlock()
	if !ok || g.connection != p.connection || !g.valid(a.now()) {
		return grant{}, denied
	}
	expected, err := requestMAC(key, g.proof, method, req)
	if err != nil || !hmac.Equal(expected, h.Proof) {
		return grant{}, denied
	}
	if _, call := req.(*v1.WorkflowRequest); call != (method == v1.Control_Workflow_FullMethodName) {
		return grant{}, denied
	}
	if _, ok := req.(*v1.StatusRequest); !ok && method == v1.Control_GetProviderStatus_FullMethodName {
		return grant{}, denied
	}
	// Keep the signed v1 status mask stable. These operations require
	// their own exact method proof and role, plus daemon opt-in.
	var allowed bool
	if harnessRole(g.role) != (method == v1.Control_RunHarness_FullMethodName) ||
		a.paperOnly != (method == v1.Control_ApplyPaperBuild_FullMethodName) ||
		a.readerOnly != (method == v1.Control_ReadWasm_FullMethodName) ||
		a.providerControlOnly && method != v1.Control_ProviderControl_FullMethodName {
		return grant{}, denied
	}
	switch method {
	case v1.Control_RecoveryKit_FullMethodName:
		r, matches := req.(*v1.RecoveryKitRequest)
		allowed = matches && g.role == "cli" && r.Generation == a.generation
	case v1.Control_ProviderControl_FullMethodName:
		r, matches := req.(*v1.ProviderControlRequest)
		allowed = matches && a.providerControl && r.Generation == a.generation && providerRole(g.role, r.Action)
	case v1.Control_QueryLocalPaper_FullMethodName:
		query, matches := req.(*v1.InvokeRequest)
		allowed = matches && a.mayQueryLocalPaper(g.role) && query.Generation == a.generation
	case v1.Control_Workflow_FullMethodName:
		call, matches := req.(*v1.WorkflowRequest)
		allowed = matches && g.role == "cli" && call.Generation == a.generation
	case v1.Control_GetAvailability_FullMethodName:
		_, matches := req.(*v1.AvailabilityRequest)
		allowed = matches && a.mayReadAvailability(g.role)
	case v1.Control_GetNodeReview_FullMethodName:
		_, matches := req.(*v1.StatusRequest)
		allowed = matches && a.mayReadReview(g.role)
	case v1.Control_GetLaunchSnapshot_FullMethodName:
		if _, ok := req.(*v1.LaunchSnapshotRequest); !ok {
			return grant{}, denied
		}
		allowed = g.role == "desktop"
	case v1.Control_Invoke_FullMethodName, v1.Control_QueryPublic_FullMethodName, v1.Control_CancelInvocation_FullMethodName,
		v1.Control_LockPlacement_FullMethodName, v1.Control_ReservePlacement_FullMethodName,
		v1.Control_PrepareLaunch_FullMethodName, v1.Control_CommitLaunch_FullMethodName:
		allowed = g.role == "cli"
	default:
		var agent bool
		if agent, allowed = agentAccess(method, g.role, req); agent {
			break
		}
		need := required(method)
		if need == 0 {
			return grant{}, denied
		}
		allowed = capabilities(g.role)&need != 0
	}
	if !allowed {
		return grant{}, status.Error(codes.PermissionDenied, "client scope does not permit this operation")
	}
	if a.walletOnly && walletAction(method) == "" && method != v1.Control_Stop_FullMethodName && method != v1.Control_GetStatus_FullMethodName {
		return grant{}, denied
	}
	if err := ctx.Err(); err != nil {
		return grant{}, err
	}
	return g, nil
}

func capabilities(role string) uint32 {
	switch role {
	case "cli":
		return 511
	case "desktop":
		return 15
	case "lifecycle":
		return 128 | 256
	}
	return 0
}
func required(method string) uint32 {
	switch method {
	case v1.Control_GetStatus_FullMethodName, v1.Control_GetActivity_FullMethodName, v1.Control_GetProviderStatus_FullMethodName:
		return 1
	case v1.Control_Watch_FullMethodName, v1.Control_WatchActivity_FullMethodName:
		return 2
	case v1.Control_Plan_FullMethodName:
		return 4
	case v1.Control_Inspect_FullMethodName:
		return 8
	case v1.Control_Approve_FullMethodName:
		return 16
	case v1.Control_Deploy_FullMethodName:
		return 32
	case v1.Control_Cancel_FullMethodName:
		return 64
	case v1.Control_Drain_FullMethodName:
		return 128
	case v1.Control_Stop_FullMethodName:
		return 256
	}
	return 0
}
