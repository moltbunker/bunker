//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

// signedWorker places a hardened ad hoc signed copy of the executable at the
// mode LocalRunner accepts and returns its pin.
func signedWorker(t *testing.T, name string) (string, [32]byte) {
	t.Helper()
	path := hardenFixture(t, name)
	if err := os.Chmod(path, 0500); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, sha256.Sum256(data)
}

// liveCapacity keeps host telemetry fresh for tests that outlast one sample.
func liveCapacity(t *testing.T) *scheduler.Scheduler {
	t.Helper()
	return capacityOf(t, 1<<30)
}

func component(t *testing.T, name string) ([]byte, [32]byte) {
	t.Helper()
	data, err := os.ReadFile(localFile(t, "target/"+name+".component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	return data, sha256.Sum256(data)
}

// storedForms lists the stored compiled files of one profile folder.
func storedForms(t *testing.T, profile string) []os.FileInfo {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(profile, "compiled", "*"+compiledSuffix))
	if err != nil {
		t.Fatal(err)
	}
	var infos []os.FileInfo
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		infos = append(infos, info)
	}
	return infos
}

// sameForm reports whether the one stored file is still the file written by
// the first compile: a rebuild always renames a new file into place.
func sameForm(t *testing.T, profile string, first os.FileInfo) bool {
	t.Helper()
	now := storedForms(t, profile)
	return len(now) == 1 && os.SameFile(now[0], first) && now[0].ModTime().Equal(first.ModTime())
}

func TestStoredFormAnswersLikeAFreshCompile(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity, profile, fresh := liveCapacity(t), scratch(t), scratch(t)
	stored := NewLocalRunner(worker, pin, profile)
	var papers []struct{ Route, Input string }
	raw, err := os.ReadFile(localFile(t, "tests/fixtures/papers.json"))
	if err != nil || json.Unmarshal(raw, &papers) != nil {
		t.Fatal("paper fixtures", err)
	}
	type call struct{ program, route, input string }
	var calls []call
	for _, p := range papers {
		calls = append(calls, call{"paper-index", p.Route, p.Input})
	}
	// Each request starts with fresh guest memory either way.
	for _, route := range []string{"echo", "memory", "memory", "bad", "loop"} {
		calls = append(calls, call{"runtime-probe", route, "probe"})
	}
	for _, c := range calls {
		data, digest := component(t, c.program)
		want, wantErr := RunLocalAgent(t.Context(), capacity, worker, pin, fresh, data, digest, c.route, []byte(c.input))
		got, gotErr := stored.Run(t.Context(), capacity, data, digest, c.route, []byte(c.input))
		if !bytes.Equal(got, want) || (got == nil) != (want == nil) || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
			t.Fatalf("%s %s: stored %q, %v; fresh %q, %v", c.program, c.route, got, gotErr, want, wantErr)
		}
	}
	if forms := storedForms(t, profile); len(forms) != 2 {
		t.Fatalf("want one stored form per program, got %d", len(forms))
	}
	if forms := storedForms(t, fresh); len(forms) != 0 {
		t.Fatal("a one-shot request stored a form")
	}
}

func TestStoredFormIsCompiledOnce(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity, profile := liveCapacity(t), scratch(t)
	data, digest := component(t, "paper-index")
	search := func(r *LocalRunner) {
		t.Helper()
		reply, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search"))
		if err != nil || string(reply) != "p002\np003" {
			t.Fatal("wrong reply", err)
		}
	}
	first := NewLocalRunner(worker, pin, profile)
	search(first)
	forms := storedForms(t, profile)
	if len(forms) != 1 {
		t.Fatalf("want one stored form, got %d", len(forms))
	}
	before := openDescriptors()
	for range 20 {
		search(first)
	}
	if !sameForm(t, profile, forms[0]) {
		t.Fatal("later requests compiled again")
	}
	if after := openDescriptors(); after > before {
		t.Fatalf("%d descriptors before 20 requests, %d after", before, after)
	}
	// A restarted daemon on the same profile folder maps the same file.
	search(NewLocalRunner(worker, pin, profile))
	if !sameForm(t, profile, forms[0]) {
		t.Fatal("restart compiled again")
	}
	// Concurrent first requests on a new profile share one compile.
	other := NewLocalRunner(worker, pin, scratch(t))
	done := make(chan error, 2)
	for range 2 {
		go func() {
			reply, err := other.Run(t.Context(), capacity, data, digest, "search", []byte("search"))
			if err == nil && string(reply) != "p002\np003" {
				err = errors.New("wrong reply")
			}
			done <- err
		}()
	}
	if err := errors.Join(<-done, <-done); err != nil {
		t.Fatal(err)
	}
	if len(storedForms(t, other.s.image.scratch)) != 1 {
		t.Fatal("concurrent requests stored more than one form")
	}
	// Two different programs starting together on a new profile both build.
	both := NewLocalRunner(worker, pin, scratch(t))
	probe, probeDigest := component(t, "runtime-probe")
	go func() {
		_, err := both.Run(t.Context(), capacity, probe, probeDigest, "echo", []byte("probe"))
		done <- err
	}()
	go func() {
		reply, err := both.Run(t.Context(), capacity, data, digest, "search", []byte("search"))
		if err == nil && string(reply) != "p002\np003" {
			err = errors.New("wrong reply")
		}
		done <- err
	}()
	if err := errors.Join(<-done, <-done); err != nil {
		t.Fatal("programs started together:", err)
	}
	if len(storedForms(t, both.s.image.scratch)) != 2 {
		t.Fatal("programs started together did not store one form each")
	}
}

// A request whose deadline ends during the first compile returns then. The
// compile goes on and the next request uses what it stored.
func TestStoredFormBuildOutlivesItsCaller(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity, profile := liveCapacity(t), scratch(t)
	data, digest := component(t, "paper-index")
	r := NewLocalRunner(worker, pin, profile)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.Run(ctx, capacity, data, digest, "search", []byte("search"))
	left := time.Since(start)
	t.Logf("caller with a 200ms deadline returned after %v: %v", left, err)
	if !errors.Is(err, context.DeadlineExceeded) || left > time.Second {
		t.Fatal("caller waited for the compile past its deadline")
	}
	var forms []os.FileInfo
	for until := time.Now().Add(30 * time.Second); len(forms) == 0 && time.Now().Before(until); {
		time.Sleep(50 * time.Millisecond)
		forms = storedForms(t, profile)
	}
	if len(forms) != 1 {
		t.Fatal("compile stopped with its caller")
	}
	t.Logf("stored form appeared %v after the first request began", time.Since(start))
	if reply, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search")); err != nil || string(reply) != "p002\np003" {
		t.Fatal("next request", err)
	}
	if !sameForm(t, profile, forms[0]) {
		t.Fatal("next request compiled again")
	}
}

func TestChangedStoredFormIsRebuilt(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity := liveCapacity(t)
	data, digest := component(t, "paper-index")
	writable := func(path string, change func() error) error {
		return errors.Join(os.Chmod(path, 0600), change(), os.Chmod(path, 0400))
	}
	for name, change := range map[string]func(path string) error{
		"edited in place": func(path string) error {
			return writable(path, func() error {
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					return err
				}
				_, err = f.WriteAt([]byte{0xff}, 4096)
				return errors.Join(err, f.Close())
			})
		},
		"replaced": func(path string) error {
			other := path + ".new"
			return errors.Join(os.WriteFile(other, data, 0400), os.Rename(other, path))
		},
		"truncated": func(path string) error {
			return writable(path, func() error { return os.Truncate(path, 4096) })
		},
		"wrong mode": func(path string) error { return os.Chmod(path, 0644) },
		"wrong name digest": func(path string) error {
			sum := sha256.Sum256(nil)
			return os.Rename(path, path[:strings.LastIndexByte(path, '-')+1]+fmt.Sprintf("%x", sum)+compiledSuffix)
		},
	} {
		t.Run(name, func(t *testing.T) {
			profile := scratch(t)
			r := NewLocalRunner(worker, pin, profile)
			if reply, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search")); err != nil || string(reply) != "p002\np003" {
				t.Fatal(err)
			}
			first := storedForms(t, profile)[0]
			if err := change(filepath.Join(profile, "compiled", first.Name())); err != nil {
				t.Fatal(err)
			}
			reply, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search"))
			if err != nil || string(reply) != "p002\np003" {
				t.Fatal("request after the change failed", err)
			}
			if now := storedForms(t, profile); len(now) != 1 || os.SameFile(now[0], first) || now[0].Mode() != 0400 {
				t.Fatal("changed form not replaced")
			}
		})
	}
	// A form whose name matches its content but which this worker build
	// cannot load reaches the worker. The worker refuses it, the request
	// fails, and the next request compiles again.
	t.Run("refused by the worker", func(t *testing.T) {
		profile := scratch(t)
		r := NewLocalRunner(worker, pin, profile)
		if _, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search")); err != nil {
			t.Fatal(err)
		}
		first := storedForms(t, profile)[0]
		path := filepath.Join(profile, "compiled", first.Name())
		form, err := os.ReadFile(path)
		if err != nil || os.Remove(path) != nil {
			t.Fatal(err)
		}
		form[5] ^= 0xff // ELF data encoding
		sum := sha256.Sum256(form)
		forged := path[:strings.LastIndexByte(path, '-')+1] + fmt.Sprintf("%x", sum) + compiledSuffix
		// Refused more often in a row than the quarantine allows. This
		// machine's own form is at fault, not the program.
		for range quarantineThreshold {
			if err := os.WriteFile(forged, form, 0400); err != nil {
				t.Fatal("forge", err)
			}
			if _, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search")); !errors.Is(err, ErrWorker) || !strings.Contains(err.Error(), "INVALID_ARTIFACT") {
				t.Fatal("worker accepted a form it cannot load", err)
			}
			if _, err := os.Lstat(forged); !os.IsNotExist(err) {
				t.Fatal("refused form kept")
			}
		}
		if reply, err := r.Run(t.Context(), capacity, data, digest, "search", []byte("search")); err != nil || string(reply) != "p002\np003" {
			t.Fatal("no recovery after refused forms", err)
		}
		if now := storedForms(t, profile); len(now) != 1 || os.SameFile(now[0], first) {
			t.Fatal("form not rebuilt")
		}
	})
}

// workerChild finds the running worker among this process's children.
func workerChild(t *testing.T) int {
	t.Helper()
	out, _ := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(os.Getpid())).Output()
	for _, field := range strings.Fields(string(out)) {
		pid, _ := strconv.Atoi(field)
		comm, _ := exec.Command("/bin/ps", "-o", "comm=", "-p", field).Output()
		if strings.HasSuffix(strings.TrimSpace(string(comm)), "/worker") {
			return pid
		}
	}
	return 0
}

func TestWorkerGetsOnlyTheStoredFormReadOnly(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity, profile := liveCapacity(t), scratch(t)
	w := &supervisor{image: workerImage{binary: worker, pin: pin, scratch: profile}, compiled: compiledIn(profile, pin)}
	echo := fixture(t, "runtime-probe", "echo", "warm")
	if out, err := w.supervise(t.Context(), capacity, testGrant(echo), echo); err != nil || out.GetDecision() == nil {
		t.Fatal("first request", err)
	}
	form, err := w.stored(t.Context(), capacity, testGrant(echo), echo.Component)
	if err != nil || form == nil {
		t.Fatal("stored form", err)
	}

	// The launch gets one extra descriptor: a read-only copy of the stored file.
	image := w.image
	image.compiled = form.file
	p, err := image.prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	extra := p.cmd.ExtraFiles
	flags, err := unix.FcntlInt(extra[0].Fd(), unix.F_GETFL, 0)
	info, serr := extra[0].Stat()
	if len(extra) != 1 || err != nil || serr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || !os.SameFile(info, form.info) ||
		p.cmd.Args[len(p.cmd.Args)-1] != compiledFlag || len(p.cmd.Env) != 0 {
		t.Fatal("launch does not pass exactly the read-only stored form")
	}
	fd := extra[0].Fd()
	if err := p.cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err == nil {
		t.Fatal("launch copy of the descriptor left open")
	}
	if _, err := form.file.Stat(); err != nil {
		t.Fatal("store lost its own descriptor")
	}
	if validLauncherFiles(p.cmd, false) || !validLauncherFiles(p.cmd, true) {
		t.Fatal("launcher accepts a descriptor it was not told about")
	}

	// Inside the sandbox the running worker holds the three pipes and the
	// stored form, read-only, and nothing else.
	loop := fixture(t, "runtime-probe", "loop", "watched")
	loop.Limits.WallMs, loop.Limits.Fuel = 3000, 1_000_000_000
	done := make(chan *wire.Result, 1)
	go func() {
		out, err := w.supervise(t.Context(), capacity, testGrant(loop), loop)
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	var pid int
	for deadline := time.Now().Add(2 * time.Second); pid == 0 && time.Now().Before(deadline); {
		pid = workerChild(t)
	}
	if pid == 0 {
		t.Fatal("worker not found")
	}
	out, err := exec.Command("/usr/sbin/lsof", "-n", "-P", "-a", "-p", strconv.Itoa(pid), "-d", "0-1023", "-F", "fan").Output()
	if err != nil {
		t.Fatal("lsof", err)
	}
	open := map[string]string{}
	var current string
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch line[0] {
		case 'f':
			current = line[1:]
			open[current] = ""
		case 'a':
			open[current] += line[1:]
		case 'n':
			open[current] += " " + line[1:]
		}
	}
	if len(open) != 4 || open["0"] == "" || open["1"] == "" || open["2"] == "" || open["3"] != "r "+form.path {
		t.Fatalf("worker descriptors %q", open)
	}
	if result := <-done; result.GetFailure() != wire.Failure_FAILURE_LIMIT {
		t.Fatal("loop did not end at its limit")
	}
}

// A stored-form request reaching a worker that was given no descriptor, or
// the wrong file, never runs the guest.
func TestStoredFormRequestWithoutItsFileFailsClosed(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity, profile := liveCapacity(t), scratch(t)
	w := &supervisor{image: workerImage{binary: worker, pin: pin, scratch: profile}, compiled: compiledIn(profile, pin)}
	req := fixture(t, "paper-index", "search", "missing")
	req.Event.Payload = []byte("search")
	grant := testGrant(req)
	form, err := w.stored(t.Context(), capacity, grant, req.Component)
	if err != nil {
		t.Fatal(err)
	}
	sent := &wire.Invoke{RequestId: req.RequestId, ComponentSha256: req.ComponentSha256, Limits: req.Limits,
		Event: req.Event, PreparedBytes: uint64(form.info.Size())}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	result, err := guardedExchange(ctx, capacity, w.image, func(input io.WriteCloser, output io.Reader) (*wire.Result, error) {
		return exchangeAs(input, output, 7, bytes.Repeat([]byte{7}, 32), grant, req, sent)
	})
	t.Logf("no descriptor: %v, %v", result.GetFailure(), err)
	// A clean temporary answer, which is no strike against the program.
	if err != nil || result.GetFailure() != wire.Failure_FAILURE_TEMPORARY || classify(result, err) != neutral {
		t.Fatal("worker without its stored form did not answer temporary", result.GetFailure(), err)
	}

	// The program itself on descriptor 3 is not a compiled form.
	copied := filepath.Join(profile, "compiled", "wrong"+compiledSuffix)
	if err := os.WriteFile(copied, req.Component, 0400); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, _ := file.Stat()
	ctx, cancel = context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	result, err = w.run(ctx, capacity, grant, req, &compiledForm{file: file, path: copied, info: info})
	if err != nil || result.GetFailure() != wire.Failure_FAILURE_INVALID_ARTIFACT {
		t.Fatalf("wrong file on descriptor 3 got %v, %v", result.GetFailure(), err)
	}
	if _, err := os.Lstat(copied); !os.IsNotExist(err) {
		t.Fatal("refused file kept")
	}

	// The launcher refuses to start a worker that was promised a descriptor
	// it does not have, and any other fourth argument.
	for _, last := range []string{compiledFlag, "other"} {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), self, launcherFlag, worker, last)
		cmd.Env = []string{}
		err = cmd.Run()
		var exit *exec.ExitError
		t.Logf("launcher with %q and no descriptor: %v", last, err)
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatal("launcher started a worker without its stored form", err)
		}
	}
}

func TestFailedCompileCountsLikeAFailedRequest(t *testing.T) {
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	capacity := liveCapacity(t)
	// Passes the runner's own admission checks but is not a component.
	bad := append([]byte("\x00asm\x0d\x00\x01\x00"), "not a component"...)
	digest := sha256.Sum256(bad)
	profile := scratch(t)
	for _, r := range []*LocalRunner{
		NewLocalRunner(worker, pin, profile),
		{s: supervisor{image: workerImage{binary: worker, pin: pin, scratch: scratch(t)}}},
	} {
		for i := range quarantineThreshold + 1 {
			_, err := r.Run(t.Context(), capacity, bad, digest, "search", nil)
			if i < quarantineThreshold && (!errors.Is(err, ErrWorker) || !strings.Contains(err.Error(), "INVALID_ARTIFACT")) {
				t.Fatalf("request %d got %v", i, err)
			}
			if i == quarantineThreshold && !errors.Is(err, ErrQuarantine) {
				t.Fatalf("not quarantined after %d failures: %v", i, err)
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(profile, "compiled")); err != nil || len(entries) != 0 {
		t.Fatal("failed compile left a file", len(entries), err)
	}
}

// scriptedAnswer is what the scripted worker sends back after the handshake.
func scriptedAnswer(t *testing.T, answer *wire.Prepared, tail []byte) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body, tail)
}

func TestCompileRefusesAWrongAnswer(t *testing.T) {
	built := filepath.Join(t.TempDir(), "scripted-worker")
	rustc := exec.CommandContext(t.Context(), "rustc", "--edition", "2024", "-D", "warnings", "-o", built, "testdata/scripted_worker.rs")
	if out, err := rustc.CombinedOutput(); err != nil {
		t.Fatalf("build scripted worker: %v\n%s", err, out)
	}
	path := filepath.Join(scratch(t), "worker")
	data, err := os.ReadFile(built)
	if err != nil || os.WriteFile(path, data, 0700) != nil {
		t.Fatal("copy scripted worker")
	}
	if err := exec.CommandContext(t.Context(), "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", path).Run(); err != nil {
		t.Fatal("sign scripted worker", err)
	}
	signed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	capacity, profile := liveCapacity(t), scratch(t)
	pin := sha256.Sum256(signed)
	s := &supervisor{image: workerImage{binary: path, pin: pin, scratch: profile}, compiled: compiledIn(profile, pin)}
	grantFor := func(program []byte) invocationGrant {
		return invocationGrant{Workload: sha256.Sum256([]byte("disposable-workload")), Component: sha256.Sum256(program)}
	}
	form := bytes.Repeat([]byte("compiled "), 4096)
	sum := sha256.Sum256(form)
	flipped := sum
	flipped[31] ^= 1
	size := uint64(len(form))

	// The scripted worker works when it tells the truth.
	honest := scriptedAnswer(t, &wire.Prepared{Sha256: sum[:], Bytes: size}, form)
	var sink bytes.Buffer
	if got, err := s.compile(t.Context(), capacity, grantFor(honest), honest, &sink); err != nil || got != sum || !bytes.Equal(sink.Bytes(), form) {
		t.Fatal("honest answer refused", err)
	}

	for name, c := range map[string]struct {
		answer *wire.Prepared
		tail   []byte
		want   error
	}{
		"wrong digest":       {&wire.Prepared{Sha256: flipped[:], Bytes: size}, form, ErrProtocol},
		"fewer bytes":        {&wire.Prepared{Sha256: sum[:], Bytes: size + 1}, form, ErrProtocol},
		"trailing bytes":     {&wire.Prepared{Sha256: sum[:], Bytes: size}, append(slices.Clone(form), 0), ErrProtocol},
		"over the cap":       {&wire.Prepared{Sha256: sum[:], Bytes: maxCompiledBytes + 1}, form, ErrProtocol},
		"no bytes":           {&wire.Prepared{Sha256: sum[:]}, nil, ErrProtocol},
		"refusal and digest": {&wire.Prepared{Failure: wire.Failure_FAILURE_INVALID_ARTIFACT, Sha256: sum[:]}, nil, ErrProtocol},
		"refusal":            {&wire.Prepared{Failure: wire.Failure_FAILURE_INVALID_ARTIFACT}, nil, ErrWorker},
	} {
		t.Run(name, func(t *testing.T) {
			program := scriptedAnswer(t, c.answer, c.tail)
			grant := grantFor(program)
			// Each wrong answer is a strike against the program, and none
			// leaves a file behind.
			for range quarantineThreshold {
				form, err := s.stored(t.Context(), capacity, grant, program)
				if form != nil || !errors.Is(err, c.want) {
					t.Fatalf("got %v, want %v", err, c.want)
				}
			}
			if _, err := s.stored(t.Context(), capacity, grant, program); !errors.Is(err, ErrQuarantine) {
				t.Fatal("wrong answers not counted", err)
			}
			if entries, err := os.ReadDir(filepath.Join(profile, "compiled")); err != nil || len(entries) != 0 {
				t.Fatal("wrong answer left a file", len(entries), err)
			}
		})
	}
}
