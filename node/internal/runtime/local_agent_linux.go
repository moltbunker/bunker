package runtime

// NewLocalRunner runs public requests in the pinned static worker under the
// Linux launcher. Every launch gets its own checked copy of the worker. A
// program is compiled once into the profile, and later launches hand the
// worker that stored form.
func NewLocalRunner(worker string, workerPin [32]byte, scratch string) *LocalRunner {
	return &LocalRunner{s: supervisor{image: workerImage{binary: worker, pin: workerPin, scratch: scratch}, compiled: compiledIn(scratch, workerPin)}}
}
