package api

import v1 "bunker.local/node/internal/rpc/controlv1"

// LaunchStatus is a local snapshot of a verified requester journal.
// The zero value means no launch. A zero approval indicates preparation
// without a recorded commit. Counts describe only unexpired evidence.
type LaunchStatus struct {
	Release, Selection, Activation, Approval    [32]byte
	Ready, Retained                             uint32
	ValidUntilMS                                int64
	HandoverMS, ScheduleExpiresMS, ClockErrorMS int64
}

// The CLI and opted-in desktop share this evidence.
// DeploymentSnapshot checks the complete projection on each path.
func (launch LaunchStatus) project(out *v1.Deployment) {
	out.ReleaseSha256, out.SelectionSha256, out.ActivationSha256 = launch.Release[:], launch.Selection[:], launch.Activation[:]
	if launch.Approval != [32]byte{} {
		out.ApprovalSha256 = launch.Approval[:]
	}
	out.Ready, out.RetainedRemote, out.ValidUntilMs = launch.Ready, launch.Retained, launch.ValidUntilMS
	out.HandoverMs, out.ScheduleExpiresMs, out.ClockErrorMs = launch.HandoverMS, launch.ScheduleExpiresMS, launch.ClockErrorMS
}
