package runtime

import "bunker.local/node/internal/scheduler"

// PaperValidator operates only on public portable data. The local daemon
// supplies the trusted installation and capacity. No guest or remote peer
// may supply the validator binary or select its pin.
type PaperValidator struct {
	image    workerImage
	capacity *scheduler.Scheduler
	history  quarantine
}

type portablePaper struct {
	data []byte
}

type checkMode string

const (
	packCore       checkMode = "BPK1"
	checkComponent checkMode = "BVC1"
	packLocalCore  checkMode = "BAG1"
	maxPortable              = 64 << 20
)
