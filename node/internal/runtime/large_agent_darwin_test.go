//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// Agents far larger than the reference guests, written here as raw
// WebAssembly and packed by the real validator. Packing never runs them.

func uleb(n uint64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7f)
		if n >>= 7; n == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func sleb(n int64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if (n == 0 && b&0x40 == 0) || (n == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func i32Const(n int64) []byte { return append([]byte{0x41}, sleb(n)...) }

// section encodes one section of count items.
func section(id byte, count int, items ...[]byte) []byte {
	body := slices.Concat(append([][]byte{uleb(uint64(count))}, items...)...)
	return slices.Concat([]byte{id}, uleb(uint64(len(body))), body)
}

// customSection pads a component to exactly size bytes.
func customSection(component []byte, size int) []byte {
	need := size - len(component)
	for n := 1; n <= 5; n++ {
		if payload := need - 1 - n; payload > 0 && len(uleb(uint64(payload))) == n {
			return slices.Concat(component, []byte{0}, uleb(uint64(payload)), []byte{0}, make([]byte, payload-1))
		}
	}
	panic("no padding of that size")
}

const (
	// Where handle writes its result, below the inputs cabi_realloc places.
	resultAt = 1024
	heapAt   = 64 << 10
	// Data segments start here.
	dataAt = 1 << 20
)

// agentCore is a stripped agent core: its memory, cabi_realloc, handle and
// its post-return, then extra functions of type (i32) -> i32.
type agentCore struct {
	pages  uint64
	handle []byte
	extra  func(index int) []byte
	count  int
	data   [][]byte
}

func (c agentCore) encode() []byte {
	i32, i64 := byte(0x7f), byte(0x7e)
	handle := slices.Repeat([]byte{i32}, 13)
	handle[10] = i64
	types := section(1, 4,
		[]byte{0x60, 4, i32, i32, i32, i32, 1, i32},
		slices.Concat([]byte{0x60, 13}, handle, []byte{1, i32}),
		[]byte{0x60, 1, i32, 0},
		[]byte{0x60, 1, i32, 1, i32},
	)
	functions := section(3, 3+c.count, append([]byte{0, 1, 2}, bytes.Repeat([]byte{3}, c.count)...))
	memory := section(5, 1, []byte{0}, uleb(c.pages))
	globals := section(6, 1, []byte{i32, 1}, i32Const(heapAt), []byte{0x0b})
	name := func(s string, kind byte, index uint64) []byte {
		return slices.Concat(uleb(uint64(len(s))), []byte(s), []byte{kind}, uleb(index))
	}
	exports := section(7, 4,
		name("memory", 2, 0), name("cabi_realloc", 0, 0),
		name("moltbunker:runtime/handler@0.1.0#handle", 0, 1),
		name("cabi_post_moltbunker:runtime/handler@0.1.0#handle", 0, 2),
	)
	body := func(b []byte) []byte { return append(uleb(uint64(len(b))), b...) }
	// A bump allocator: align the next free byte and move past the request.
	realloc := []byte{1, 1, i32, 0x23, 0, 0x20, 2, 0x6a, 0x41, 1, 0x6b, 0x41, 0, 0x20, 2, 0x6b, 0x71,
		0x22, 4, 0x20, 3, 0x6a, 0x24, 0, 0x20, 4, 0x0b}
	bodies := [][]byte{body(realloc), body(c.handle), body([]byte{0, 0x0b})}
	for i := range c.count {
		bodies = append(bodies, body(c.extra(i)))
	}
	code := section(10, len(bodies), bodies...)
	var segments [][]byte
	at := int64(dataAt)
	for _, d := range c.data {
		segments = append(segments, slices.Concat([]byte{0}, i32Const(at), []byte{0x0b}, uleb(uint64(len(d))), d))
		at += int64(len(d))
	}
	data := section(11, len(segments), segments...)
	return slices.Concat([]byte("\x00asm\x01\x00\x00\x00"), types, functions, memory, globals, exports, code, data)
}

// answer stores an ok decision whose reply is the given bytes of memory
// and returns its address. Effects are empty and the state is unchanged.
func answer(reply, length int64) []byte {
	var b []byte
	put := func(op, align byte, offset uint64, value int64) {
		b = slices.Concat(b, i32Const(resultAt), i32Const(value), []byte{op, align}, uleb(offset))
	}
	put(0x3a, 0, 0, 0)
	put(0x3a, 0, 4, 0)
	put(0x3a, 0, 16, 1)
	put(0x36, 2, 20, reply)
	put(0x36, 2, 24, length)
	put(0x36, 2, 28, 0)
	put(0x36, 2, 32, 0)
	return append(b, i32Const(resultAt)...)
}

// growAgent grows its memory to the page count in its four-byte input,
// writes every byte it gained and replies with its final page count.
func growAgent() []byte {
	handle := slices.Concat(
		[]byte{1, 2, 0x7f},
		[]byte{0x20, 5, 0x28, 0, 0, 0x21, 13}, // want = load(payload)
		[]byte{0x3f, 0, 0x21, 14},             // before = memory.size
		[]byte{0x20, 13, 0x20, 14, 0x6b, 0x40, 0, 0x41, 0x7f, 0x46, 0x04, 0x40, 0, 0x0b}, // grow or trap
		[]byte{0x20, 14, 0x41, 16, 0x74}, i32Const(0xa5),
		[]byte{0x20, 13, 0x20, 14, 0x6b, 0x41, 16, 0x74, 0xfc, 11, 0}, // fill what was gained
		i32Const(resultAt), []byte{0x3f, 0, 0x36, 2, 64}, // reply = memory.size
		answer(resultAt+64, 4), []byte{0x0b},
	)
	return agentCore{pages: 17, handle: handle}.encode()
}

// Loops of arithmetic and memory reads, and a call, as compiled code has.
func plainFunction(i int) []byte {
	b := []byte{1, 2, 0x7f, 0x02, 0x40, 0x03, 0x40}
	for step := range 12 {
		b = slices.Concat(b, []byte{0x20, 1}, i32Const(int64(i*31+step*7)|1), []byte{0x6c},
			i32Const(int64(i*17+step)), []byte{0x6a, 0x21, 1},
			[]byte{0x20, 2, 0x20, 1}, i32Const(0xfffc), []byte{0x71, 0x28, 2}, uleb(dataAt), []byte{0x73, 0x21, 2})
	}
	b = append(b, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0, 0x0b, 0x0b)
	if i > 0 {
		b = slices.Concat(b, []byte{0x20, 2, 0x45, 0x04, 0x40, 0x41, 1, 0x10}, uleb(uint64(i+2)), []byte{0x1a, 0x0b})
	}
	return append(b, 0x20, 2, 0x0b)
}

// Loops that each leave through a br_table into eight nested blocks.
func branchFunction(i int) []byte {
	b := []byte{1, 1, 0x7f}
	for range 8 {
		b = append(b, 0x03, 0x40)
		b = append(b, bytes.Repeat([]byte{0x02, 0x40}, 8)...)
		b = append(b, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x41, 15, 0x71, 0x0e, 32)
		for target := range 32 {
			b = append(b, byte(target%8))
		}
		b = append(b, 7)
		for block := range 8 {
			b = slices.Concat(b, []byte{0x0b, 0x20, 1}, i32Const(int64(i+block)), []byte{0x6a, 0x21, 1})
		}
		b = append(b, 0x20, 0, 0x0d, 0, 0x0b)
	}
	return append(b, 0x20, 1, 0x0b)
}

// programCore is a core of exactly size bytes whose handle replies with the
// first eight bytes of its data. Functions fill code, segments fill data.
func programCore(size, code int, function func(int) []byte) []byte {
	count := 0
	for written := 0; written < code; count++ {
		written += len(function(count)) + 3
	}
	random := uint64(0x9e3779b97f4a7c15)
	segment := func(n int) []byte {
		d := make([]byte, n)
		for i := range d {
			random ^= random << 13
			random ^= random >> 7
			random ^= random << 17
			d[i] = byte(random)
		}
		return d
	}
	c := agentCore{
		pages:  uint64(dataAt+size-code)>>16 + 2,
		handle: slices.Concat([]byte{0}, answer(dataAt, 8), []byte{0x0b}),
		extra:  function, count: count,
	}
	left := size - len(c.encode())
	for left > 0 {
		n := min(left, 64<<10)
		c.data = append(c.data, segment(n))
		left -= n
	}
	copy(c.data[0], "large-ok")
	// Segment headers take room too. Resize the last one until it fits.
	for over := len(c.encode()) - size; over != 0; over = len(c.encode()) - size {
		last := c.data[len(c.data)-1]
		if over > 0 {
			c.data[len(c.data)-1] = last[:len(last)-over]
		} else {
			c.data[len(c.data)-1] = append(last, make([]byte, -over)...)
		}
	}
	return c.encode()
}

// workerBuild is the worker build under test: the project's debug build
// unless BUNKER_TEST_WORKER names another build of the same source.
func workerBuild(t *testing.T) string {
	t.Helper()
	path := os.Getenv("BUNKER_TEST_WORKER")
	if path == "" {
		return localFile(t, "target/debug/bunker-worker")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("BUNKER_TEST_WORKER is not an absolute path")
	}
	return path
}

func buildUnderTest(t *testing.T) (string, [32]byte) {
	t.Helper()
	rel, err := filepath.Rel(localFile(t, "."), workerBuild(t))
	if err != nil {
		t.Fatal(err)
	}
	return signedWorker(t, rel)
}

// packAgent wraps a stripped core in agent.wit with the validator from the
// same build. Packing only encodes and validates. It never runs the guest.
func packAgent(t *testing.T, core []byte) ([]byte, [32]byte) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(workerBuild(t)), "bunker-validator"), "--stdio")
	cmd.Env = []string{}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	packed, err := validateExchange(input, output, packLocalCore, nonce, sha256.Sum256(core), core)
	if err := errors.Join(err, cmd.Wait()); err != nil {
		t.Fatal("pack", err)
	}
	return packed.data, sha256.Sum256(packed.data)
}

// capacityOf is a scheduler with this much memory for workers whose host
// telemetry stays fresh.
func capacityOf(t *testing.T, memory uint64) *scheduler.Scheduler {
	t.Helper()
	s, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: memory, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	update := func() error {
		return s.Update(scheduler.Sample{ObservedAt: time.Now(), FreeMemoryBytes: max(2*memory, 2<<30),
			FreeDiskBytes: 2 << 30, PowerKnown: true, SleepKnown: true, PressureKnown: true})
	}
	if err := update(); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				_ = update()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	return s
}

// children reports the largest peak memory of any child process waited
// for so far, and the processor time all of them used.
func children(t *testing.T) (uint64, time.Duration) {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru); err != nil {
		t.Fatal(err)
	}
	return uint64(ru.Maxrss), time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func storedSize(t *testing.T, profile string) int64 {
	t.Helper()
	forms := storedForms(t, profile)
	if len(forms) != 1 {
		t.Fatalf("want one stored form, got %d", len(forms))
	}
	return forms[0].Size()
}

// A 512 MiB grant lets a guest use just under 512 MiB. A smaller grant, or
// one page more, ends the request at its limit, not in a crash.
func TestRunWithinGrowsTo512MiB(t *testing.T) {
	worker, pin := buildUnderTest(t)
	capacity, profile := capacityOf(t, 1<<30), scratch(t)
	component, digest := packAgent(t, growAgent())
	const grant = 512 << 20
	run := func(memory uint64, want uint32) ([]byte, error) {
		return NewLocalRunner(worker, pin, profile).RunWithin(t.Context(), capacity, memory, 64<<10, component, digest, "grow", pages(want))
	}
	if reply, err := run(64<<20, 17); err != nil || !bytes.Equal(reply, pages(17)) {
		t.Fatal("first request", reply, err)
	}
	form := storedSize(t, profile)
	before, _ := children(t)

	start := time.Now()
	reply, err := run(grant, grant>>16-1)
	took := time.Since(start)
	peak, _ := children(t)
	reserved := uint64(grant + workerOverhead + form)
	t.Logf("%d pages: %v in %v, worker peak %d MiB (earlier children %d MiB), reserved %d MiB",
		grant>>16-1, err, took, peak>>20, before>>20, reserved>>20)
	if err != nil || !bytes.Equal(reply, pages(grant>>16-1)) {
		t.Fatal("512 MiB grant", reply, err)
	}
	if peak <= before || peak > reserved || peak < grant-(32<<20) {
		t.Fatalf("worker peak %d outside (%d, %d]", peak, before, reserved)
	}

	for _, c := range []struct {
		memory uint64
		want   uint32
	}{{64 << 20, grant>>16 - 1}, {grant, grant>>16 + 1}} {
		start := time.Now()
		_, err := run(c.memory, c.want)
		t.Logf("%d pages with %d MiB: %v in %v", c.want, c.memory>>20, err, time.Since(start))
		if !isLimit(err) {
			t.Fatal("not refused at the limit", err)
		}
	}
}

// RunWithin refuses limits and programs beyond the engine contract before
// it reserves anything or starts a process.
func TestRunWithinRefusesBeyondItsCeilings(t *testing.T) {
	worker, pin := buildUnderTest(t)
	capacity := liveCapacity(t)
	small, _ := packAgent(t, growAgent())
	over := customSection(small, maxPortable+1)
	r := NewLocalRunner(worker, pin, scratch(t))
	_, cpu := children(t)
	for _, c := range []struct {
		memory  uint64
		reply   uint32
		program []byte
	}{
		{0, 64 << 10, small}, {maxGuestMemory + 1, 64 << 10, small},
		{64 << 20, 0, small}, {64 << 20, maxReplyBytes + 1, small},
		{64 << 20, 64 << 10, over},
	} {
		_, err := r.RunWithin(t.Context(), capacity, c.memory, c.reply, c.program, sha256.Sum256(c.program), "grow", pages(17))
		if !errors.Is(err, ErrInvocation) {
			t.Fatalf("memory %d, reply %d, program %d: %v", c.memory, c.reply, len(c.program), err)
		}
	}
	// The supervisor refuses the oversized program too.
	req := request(over, "grow", "oversized")
	if _, err := r.s.supervise(t.Context(), capacity, testGrant(req), req); !errors.Is(err, ErrInvocation) {
		t.Fatal("supervisor admitted a program over the limit", err)
	}
	if _, now := children(t); now != cpu || capacity.Stats().ActiveJobs != 0 || len(storedForms(t, r.s.image.scratch)) != 0 {
		t.Fatal("a refused request started work")
	}
}

// Every reply limit the supervisor admits reaches a worker that honours it.
func TestRunWithinReplyCeiling(t *testing.T) {
	worker, pin := buildUnderTest(t)
	capacity := liveCapacity(t)
	data, digest := component(t, "paper-index")
	r := NewLocalRunner(worker, pin, scratch(t))
	for _, reply := range []uint32{1 << 20, maxReplyBytes} {
		got, err := r.RunWithin(t.Context(), capacity, 64<<20, reply, data, digest, "search", []byte("search"))
		if err != nil || string(got) != "p002\np003" {
			t.Errorf("reply limit %d: %q, %v", reply, got, err)
		}
	}
}

// A one-shot request for a program too large to compile inside one request
// compiles it into a stored form, runs it from there and leaves nothing.
func TestOneShotStoresAProgramTooLargeForOneMessage(t *testing.T) {
	worker, pin := buildUnderTest(t)
	component, digest := packAgent(t, programCore(5<<20, 4<<20, plainFunction))
	if len(component) <= maxInlineProgram {
		t.Fatal("program small enough to send whole", len(component))
	}
	profile := scratch(t)
	start := time.Now()
	reply, err := RunLocalAgent(t.Context(), liveCapacity(t), worker, pin, profile, component, digest, "large", nil)
	t.Logf("%d byte program: %q, %v in %v", len(component), reply, err, time.Since(start))
	if err != nil || string(reply) != "large-ok" {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(profile, "compiled")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("stored form left behind", err)
	}
}

// The reservation is the grant, the worker and the stored form, and never
// less than workerReservation. A scheduler one byte short refuses the
// request before any worker starts.
func TestReservationFollowsTheGrant(t *testing.T) {
	worker, pin := buildUnderTest(t)
	component, digest := packAgent(t, growAgent())
	profile := scratch(t)
	run := func(capacity, grant uint64) error {
		_, err := NewLocalRunner(worker, pin, profile).RunWithin(t.Context(), capacityOf(t, capacity), grant, 64<<10, component, digest, "grow", pages(17))
		return err
	}
	// Compile first, so later requests reserve for themselves alone.
	if err := run(1<<30, 64<<20); err != nil {
		t.Fatal(err)
	}
	form := uint64(storedSize(t, profile))
	for _, c := range []struct{ grant, need uint64 }{
		{64 << 20, workerReservation},
		{448 << 20, 448<<20 + workerOverhead + form},
		{512 << 20, 512<<20 + workerOverhead + form},
	} {
		_, before := children(t)
		err := run(c.need-1, c.grant)
		_, after := children(t)
		t.Logf("%d MiB grant with %d bytes free: %v", c.grant>>20, c.need-1, err)
		if !errors.Is(err, scheduler.ErrCapacity) || after != before {
			t.Fatal("not refused before any process started")
		}
		if err := run(c.need, c.grant); err != nil {
			t.Fatalf("%d MiB grant with %d bytes free: %v", c.grant>>20, c.need, err)
		}
	}
}

func heavy(t *testing.T) {
	if os.Getenv("BUNKER_LARGE_PROGRAMS") == "" {
		t.Skip("set BUNKER_LARGE_PROGRAMS=1 to compile the largest programs")
	}
}

// firstAndStored runs a program once, which compiles and stores it, then
// five more times from the stored form. It returns the first time and the
// median of the others.
func firstAndStored(t *testing.T, r *LocalRunner, capacity *scheduler.Scheduler, program []byte, digest [32]byte, route, input, want string) (time.Duration, time.Duration) {
	t.Helper()
	var times []time.Duration
	for range 6 {
		start := time.Now()
		reply, err := r.RunWithin(t.Context(), capacity, 64<<20, 64<<10, program, digest, route, []byte(input))
		times = append(times, time.Since(start))
		if err != nil || string(reply) != want {
			t.Fatalf("request %d: %q, %v", len(times), reply, err)
		}
	}
	stored := slices.Clone(times[1:])
	slices.Sort(stored)
	t.Logf("first request %v, stored requests %v", times[0], times[1:])
	return times[0], stored[2]
}

// A program just under 64 MiB compiles once within its allowance and
// reservation. Later requests map the stored form. One byte more is refused.
func TestLargestProgramCompilesOnce(t *testing.T) {
	heavy(t)
	worker, pin := buildUnderTest(t)
	small, _ := packAgent(t, growAgent())
	core := programCore(maxPortable-(len(small)-len(growAgent()))-4096, 48<<20, plainFunction)
	start := time.Now()
	component, digest := packAgent(t, core)
	t.Logf("core %d bytes, component %d bytes, %d under 64 MiB, packed in %v", len(core), len(component), maxPortable-len(component), time.Since(start))
	if len(component) > maxPortable || len(component) < maxPortable-(64<<10) {
		t.Fatal("component not just under the limit")
	}
	capacity, profile := capacityOf(t, 4<<30), scratch(t)
	packed, before := children(t)
	r := NewLocalRunner(worker, pin, profile)
	first, stored := firstAndStored(t, r, capacity, component, digest, "large", "", "large-ok")
	peak, after := children(t)
	form := storedSize(t, profile)
	t.Logf("compile about %v of %v allowed, %v of processor for all six requests, peak %d MiB of %d MiB reserved (packing peak %d MiB), stored form %d MiB of %d MiB, stored request median %v",
		first-stored, prepareAllowance(len(component)), after-before, peak>>20, prepareMemory(len(component))>>20, packed>>20, form>>20, compiledLimit(len(component))>>20, stored)
	if stored >= time.Second {
		t.Error("stored request not under one second")
	}

	over := customSection(component, maxPortable+1)
	_, err := r.RunWithin(t.Context(), capacity, 64<<20, 64<<10, over, sha256.Sum256(over), "large", nil)
	t.Logf("%d byte program: %v", len(over), err)
	if !errors.Is(err, ErrInvocation) {
		t.Fatal(err)
	}
}

// Many loops that branch through br_table are the slowest code per byte to
// compile. Report how long about 2 MiB of it takes, and paper-index.
func TestCompileTimes(t *testing.T) {
	heavy(t)
	worker, pin := buildUnderTest(t)
	capacity := capacityOf(t, 2<<30)
	branches, digest := packAgent(t, programCore(2<<20, 2<<20-(64<<10), branchFunction))
	profile := scratch(t)
	first, stored := firstAndStored(t, NewLocalRunner(worker, pin, profile), capacity, branches, digest, "large", "", "large-ok")
	peak, _ := children(t)
	t.Logf("branches: %d bytes, compile about %v of %v allowed, peak %d MiB, stored form %d MiB, stored request median %v",
		len(branches), first-stored, prepareAllowance(len(branches)), peak>>20, storedSize(t, profile)>>20, stored)
	paper, paperDigest := component(t, "paper-index")
	first, stored = firstAndStored(t, NewLocalRunner(worker, pin, scratch(t)), capacity, paper, paperDigest, "search", "search", "p002\np003")
	t.Logf("paper-index: first request %v, stored request median %v", first, stored)
}

// A program that is all code and almost no data: function bodies up to the
// worker's code limit and one eight-byte segment. Compiling it is the most a
// program can ask of a compile, so it must still fit prepareMemory, and its
// stored form must fit compiledLimit.
func TestDenseCodeCompilesWithinItsReservation(t *testing.T) {
	heavy(t)
	worker, pin := buildUnderTest(t)
	c := agentCore{
		pages:  dataAt>>16 + 2,
		handle: slices.Concat([]byte{0}, answer(dataAt, 8), []byte{0x0b}),
		extra:  plainFunction,
		data:   [][]byte{[]byte("large-ok")},
	}
	// The three fixed bodies take less than 256 bytes.
	code := 256
	for ; code+len(plainFunction(c.count)) <= maxCodeBytes; c.count++ {
		code += len(plainFunction(c.count))
	}
	core := c.encode()
	start := time.Now()
	component, digest := packAgent(t, core)
	t.Logf("%d functions, code at most %d bytes, core %d bytes, component %d bytes, packed in %v",
		c.count, code, len(core), len(component), time.Since(start))
	capacity, profile := capacityOf(t, 4<<30), scratch(t)
	packed, before := children(t)
	r := NewLocalRunner(worker, pin, profile)
	first, stored := firstAndStored(t, r, capacity, component, digest, "large", "", "large-ok")
	peak, after := children(t)
	form := storedSize(t, profile)
	t.Logf("compile about %v of %v allowed, %v of processor for all six requests (compile limit %ds), peak %d MiB of %d MiB reserved (packing peak %d MiB), stored form %d MiB of %d MiB allowed, stored request median %v",
		first-stored, prepareAllowance(len(component)), after-before, prepareCPUSeconds, peak>>20,
		prepareMemory(len(component))>>20, packed>>20, form>>20, compiledLimit(len(component))>>20, stored)
	if peak > prepareMemory(len(component)) || uint64(form) > compiledLimit(len(component)) {
		t.Error("the compile went past its reservation")
	}
}
