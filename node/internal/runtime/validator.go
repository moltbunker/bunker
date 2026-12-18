package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"time"

	"bunker.local/node/internal/scheduler"
)

func NewPaperValidator(path string, pin [32]byte, scratch string, capacity *scheduler.Scheduler) *PaperValidator {
	return &PaperValidator{image: workerImage{binary: path, pin: pin, scratch: scratch}, capacity: capacity}
}

// CheckCapacity checks the spare validation slot before a transfer spends
// bandwidth. Check still acquires the actual reservation against live limits.
func (v *PaperValidator) CheckCapacity(capacity *scheduler.Scheduler, workerBytes uint64) error {
	if v == nil || capacity == nil || v.capacity != capacity || workerBytes < workerReservation {
		return ErrInvocation
	}
	free, _ := capacity.Remaining()
	if free.MaxJobs < 1 || free.MemoryBytes < workerReservation || free.StorageBytes < maxBinaryBytes {
		return scheduler.ErrCapacity
	}
	return nil
}

// Pack accepts only the digest-matched core supplied by the isolated build
// controller. A successful response is still subject to release approval.
func (v *PaperValidator) Pack(ctx context.Context, core []byte, expected [32]byte) ([]byte, error) {
	return v.validate(ctx, packCore, core, expected)
}

// Check runs the same independent corpus on an existing component. Callers
// verify release authority and pass its pinned digest independently.
func (v *PaperValidator) Check(ctx context.Context, component []byte, expected [32]byte) error {
	_, err := v.validate(ctx, checkComponent, component, expected)
	return err
}

func (v *PaperValidator) validate(parent context.Context, mode checkMode, input []byte, expected [32]byte) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if v == nil || v.capacity == nil || len(input) < 8 || len(input) > maxPortable || expected == ([32]byte{}) {
		return nil, ErrInvocation
	}
	var prefix string
	switch mode {
	case packCore, packLocalCore:
		prefix = "\x00asm\x01\x00\x00\x00"
	case checkComponent:
		prefix = "\x00asm\x0d\x00\x01\x00"
	default:
		return nil, ErrInvocation
	}
	if !bytes.HasPrefix(input, []byte(prefix)) || sha256.Sum256(input) != expected {
		return nil, ErrInvocation
	}
	timeout := setupAllowance
	if mode != packLocalCore {
		// Seven isolated paper-index queries at up to one second each.
		timeout += 7 * time.Second
	}
	ctx, cancel := context.WithTimeoutCause(parent, timeout, ErrWatchdog)
	defer cancel()
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == ([32]byte{}) {
		return nil, ErrProtocol
	}
	slot, err := v.capacity.Reserve(context.WithoutCancel(ctx), scheduler.Job{
		ID: "validate-" + hex.EncodeToString(nonce[:]), MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes,
	})
	if err != nil {
		return nil, err
	}
	defer slot.Release()
	key := workloadKey{sha256.Sum256([]byte("bunker/paper-validator/v1/" + string(mode))), expected}
	if err := v.history.begin(key); err != nil {
		return nil, err
	}
	result, err := guardedExchange(ctx, v.capacity, v.image, func(stdin io.WriteCloser, stdout io.Reader) (*portablePaper, error) {
		return validateExchange(stdin, stdout, mode, nonce, expected, input)
	})
	if err != nil {
		v.history.finish(key, classify(nil, err))
		return nil, err
	}
	v.history.finish(key, healthy)
	return result.data, nil
}

// No general-purpose request channel. Exactly one input and one bounded
// response tied to the same process, challenge, content and clean exit.
func validateExchange(in io.WriteCloser, out io.Reader, mode checkMode, challenge, digest [32]byte, data []byte) (*portablePaper, error) {
	var success string
	switch mode {
	case packCore, checkComponent:
		success = "BOK1"
	case packLocalCore:
		success = "BAK1"
	default:
		return nil, ErrInvocation
	}
	var request [72]byte
	copy(request[:4], mode)
	copy(request[4:36], challenge[:])
	copy(request[36:68], digest[:])
	binary.BigEndian.PutUint32(request[68:], uint32(len(data)))
	for _, part := range [][]byte{request[:], data} {
		if n, err := in.Write(part); err != nil || n != len(part) {
			return nil, ErrWorker
		}
	}
	if in.Close() != nil {
		return nil, ErrWorker
	}
	var response [104]byte
	if _, err := io.ReadFull(out, response[:]); err != nil || string(response[:4]) != success ||
		!bytes.Equal(response[4:68], request[4:68]) {
		return nil, ErrProtocol
	}
	n := binary.BigEndian.Uint32(response[100:])
	if n < 8 || n > maxPortable {
		return nil, ErrOutput
	}
	component := make([]byte, n)
	if _, err := io.ReadFull(out, component); err != nil || !bytes.HasPrefix(component, []byte("\x00asm\x0d\x00\x01\x00")) ||
		sha256.Sum256(component) != [32]byte(response[68:100]) || (mode == checkComponent && !bytes.Equal(component, data)) {
		return nil, ErrProtocol
	}
	var trailing [1]byte
	if n, err := io.ReadFull(out, trailing[:]); n != 0 || err != io.EOF {
		return nil, ErrProtocol
	}
	return &portablePaper{component}, nil
}
