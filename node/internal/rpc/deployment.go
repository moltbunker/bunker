package rpc

import (
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// DeploymentSnapshot validates the entire projection and removes claims
// that expired in transit. A schedule or its approval alone says nothing
// about current readiness. The input is never mutated.
func DeploymentSnapshot(d *v1.Deployment, now time.Time) (*v1.Deployment, error) {
	if err := CheckKnown(d); err != nil {
		return nil, err
	}
	if !deploymentID.MatchString(d.DeploymentId) || !validCommitment(d.PlanSha256) ||
		d.Revision == 0 || (d.Phase != "pending" && d.Phase != "cancelled") {
		return nil, ErrControl
	}
	// Legacy snapshots omit the whole schedule. A scheduled launch needs
	// room for service after both clock margins, and pre-handover claims
	// must end by the earliest possible cutover, even if already stale.
	handover, expiry, skew := d.HandoverMs, d.ScheduleExpiresMs, d.ClockErrorMs
	if handover != 0 || expiry != 0 || skew != 0 {
		const lastUTCMillisecond = 253402300799999
		if d.ReleaseSha256 == nil || handover <= 0 || handover >= expiry || expiry > lastUTCMillisecond ||
			skew <= 0 || skew > (24*time.Hour).Milliseconds() || expiry-handover <= 2*skew ||
			d.ValidUntilMs != 0 && d.ValidUntilMs > handover-skew {
			return nil, ErrControl
		}
	}
	noClaims := d.Ready == 0 && d.RetainedRemote == 0 && d.ValidUntilMs == 0
	if d.ReleaseSha256 == nil {
		if d.SelectionSha256 != nil || d.ActivationSha256 != nil || d.ApprovalSha256 != nil || !noClaims {
			return nil, ErrControl
		}
		return d, nil
	}
	if d.Phase != "pending" {
		return nil, ErrControl
	}
	seen := map[[32]byte]bool{[32]byte(d.PlanSha256): true}
	pins := [][]byte{d.ReleaseSha256, d.SelectionSha256, d.ActivationSha256}
	if d.ApprovalSha256 != nil {
		pins = append(pins, d.ApprovalSha256)
	}
	for _, pin := range pins {
		if !validCommitment(pin) || seen[[32]byte(pin)] {
			return nil, ErrControl
		}
		seen[[32]byte(pin)] = true
	}
	if noClaims {
		return d, nil
	}
	end := time.UnixMilli(d.ValidUntilMs)
	if d.Ready < 2 || d.Ready > 3 || d.RetainedRemote != 2 || d.ValidUntilMs <= 0 ||
		end.After(now.Add(15*time.Second)) {
		return nil, ErrControl
	}
	if !now.Before(end) {
		d = proto.Clone(d).(*v1.Deployment)
		d.Ready, d.RetainedRemote, d.ValidUntilMs = 0, 0, 0
	}
	return d, nil
}

func launchSnapshot(reply *v1.LaunchSnapshot, now time.Time) (*v1.LaunchSnapshot, error) {
	if err := CheckKnown(reply); err != nil {
		return nil, err
	}
	if proto.Size(reply) > controlLimit(reply) {
		return nil, ErrSize
	}
	if reply.Generation == 0 || len(reply.RequestId) > 128 || !identifier.MatchString(reply.RequestId) {
		return nil, ErrControl
	}
	d, err := DeploymentSnapshot(reply.Deployment, now)
	if err != nil || d.Phase != "pending" {
		return nil, ErrControl
	}
	if d != reply.Deployment {
		return &v1.LaunchSnapshot{RequestId: reply.RequestId, Generation: reply.Generation, Deployment: d}, nil
	}
	return reply, nil
}

// CheckLaunchSnapshot binds this desktop read to one request and boot.
// Always use the returned snapshot, as the evidence may have expired.
func CheckLaunchSnapshot(req *v1.LaunchSnapshotRequest, reply *v1.LaunchSnapshot, now time.Time) (*v1.LaunchSnapshot, error) {
	if CheckRequest(req) != nil || req.Generation != reply.GetGeneration() || req.Header.RequestId != reply.GetRequestId() {
		return nil, ErrControl
	}
	return launchSnapshot(reply, now)
}

func controlSnapshot(m proto.Message) (proto.Message, error) {
	if d, ok := m.(*v1.Deployment); ok {
		return DeploymentSnapshot(d, time.Now())
	}
	if reply, ok := m.(*v1.LaunchSnapshot); ok {
		return launchSnapshot(reply, time.Now())
	}
	return m, checkControl(m)
}
