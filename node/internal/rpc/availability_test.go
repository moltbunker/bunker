package rpc

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Use fixed Unix milliseconds so no test depends on the system clock or
// on a grant built by the production schedule evaluator.
const (
	availabilityStart int64 = 1_800_000_000_000
	availabilityCut         = availabilityStart + 10_000
	availabilityEnd         = availabilityStart + 60_000
	availabilityError int64 = 40
)

func availabilityPair(standby bool) (*v1.AvailabilityRequest, *v1.Availability) {
	req := &v1.AvailabilityRequest{Header: controlHeader(), Generation: 1<<53 + 1, Standby: standby}
	a := &v1.Availability{
		RequestId: req.Header.RequestId, Generation: req.Generation,
		ReleaseSha256: bytes.Repeat([]byte{1}, 32), ActivationSha256: bytes.Repeat([]byte{2}, 32),
		IssuedMs: availabilityStart, HandoverMs: availabilityCut, ExpiresMs: availabilityEnd,
		ClockErrorMs: availabilityError, CutoffMs: availabilityEnd - availabilityError,
		ObservedMs: availabilityCut + 1000, EstimateMs: availabilityCut + 999,
		Window: v1.Availability_WINDOW_ELIGIBLE, Eligible: 0b1110,
	}
	if standby {
		a.Standby = &v1.StandbyStatus{Stage: v1.StandbyStatus_STAGE_PUBLISHED, Sources: 6, VerifiedMs: availabilityCut + 100}
	} else {
		a.Reader = &v1.ReaderStatus{Seeds: 0b1101, Last: &v1.ReadObservation{
			CompletedMs: availabilityCut + 900, Lookups: 0b0101, Queries: 0b1100, Directory: 3, Responder: 4,
			Outcome: v1.ReadObservation_OUTCOME_ANSWERED,
		}}
	}
	return req, a
}

func availabilityWire(t *testing.T, m proto.Message) []byte {
	t.Helper()
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertAvailability(t *testing.T, req *v1.AvailabilityRequest, reply *v1.Availability) {
	t.Helper()
	if err := CheckAvailability(req, reply); err != nil {
		t.Fatal("valid paired observation rejected", err)
	}
	codec := controlCodec{}
	for _, m := range []proto.Message{req, reply} {
		wire := availabilityWire(t, m)
		encoded, err := codec.Marshal(m)
		if err != nil {
			t.Fatal("valid observation failed encoding", err)
		}
		got := encoded.Materialize()
		if !bytes.Equal(got, wire) || len(got) > 512 {
			encoded.Free()
			t.Fatal("changed availability wire representation")
		}
		decoded := m.ProtoReflect().New().Interface()
		err = codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(got[:1]), mem.SliceBuffer(got[1:])}, decoded)
		encoded.Free()
		if err != nil || !proto.Equal(decoded, m) {
			t.Fatal("fragmented availability changed", err)
		}
	}
}

func rejectAvailabilityBytes(t *testing.T, dst proto.Message, raw []byte, want error) {
	t.Helper()
	before := proto.Clone(dst)
	err := DecodeControl(raw, dst)
	if err == nil || want != nil && !errors.Is(err, want) || !proto.Equal(before, dst) {
		t.Fatal("invalid availability accepted, misclassified or exposed", err)
	}
}

// Check both the in-memory pair and the wire endpoints. Cross-request
// binding is separate: two valid messages need not form a valid pair.
func rejectAvailability(t *testing.T, req *v1.AvailabilityRequest, reply *v1.Availability, bad proto.Message) {
	t.Helper()
	if err := CheckAvailability(req, reply); !errors.Is(err, ErrControl) {
		t.Fatal("accepted invalid availability", err)
	}
	if encoded, err := (controlCodec{}).Marshal(bad); err == nil {
		encoded.Free()
		t.Fatal("sent invalid availability")
	}
	goodReq, goodReply := availabilityPair(req.Standby)
	var dst proto.Message = goodReply
	if bad == req {
		dst = goodReq
	}
	rejectAvailabilityBytes(t, dst, availabilityWire(t, bad), nil)
}

func TestAvailabilityWireRootsAndLimits(t *testing.T) {
	for _, standby := range []bool{false, true} {
		req, reply := availabilityPair(standby)
		assertAvailability(t, req, reply)
		req.Header.RequestId = strings.Repeat("x", 128)
		reply.RequestId = req.Header.RequestId
		req.Header.Profile = strings.Repeat("p", 64)
		req.Header.Nonce, req.Header.Proof = bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
		req.Generation, reply.Generation = math.MaxUint64, math.MaxUint64
		assertAvailability(t, req, reply)
	}
	req, reply := availabilityPair(false)
	_, d := availabilityPair(true)
	codec := controlCodec{}
	for _, nested := range []proto.Message{reply.Reader, reply.Reader.Last, d.Standby} {
		if raw, err := codec.Marshal(nested); !errors.Is(err, ErrControl) {
			raw.Free()
			t.Fatal("nested message accepted as RPC root", err)
		}
		rejectAvailabilityBytes(t, nested, availabilityWire(t, nested), ErrControl)
	}
	for _, dst := range []proto.Message{req, reply} {
		rejectAvailabilityBytes(t, dst, nil, ErrSize)
		rejectAvailabilityBytes(t, dst, make([]byte, 512), ErrControl)
		rejectAvailabilityBytes(t, dst, make([]byte, 513), ErrSize)
		large := proto.Clone(dst)
		large.ProtoReflect().SetUnknown(make([]byte, 513))
		if raw, err := codec.Marshal(large); !errors.Is(err, ErrSize) {
			raw.Free()
			t.Fatal("missing outgoing cap", err)
		}
		before := proto.Clone(dst)
		fragments := mem.BufferSlice{mem.SliceBuffer(make([]byte, 512)), mem.SliceBuffer{1}}
		if err := codec.Unmarshal(fragments, dst); !errors.Is(err, ErrSize) || !proto.Equal(before, dst) {
			t.Fatal("fragmented input bypassed cap", err)
		}
	}
	rejectAvailabilityBytes(t, req, availabilityWire(t, reply), nil)
	rejectAvailabilityBytes(t, reply, availabilityWire(t, req), nil)
}

func TestAvailabilityRequestAndBinding(t *testing.T) {
	readerReq, reader := availabilityPair(false)
	standbyReq, standby := availabilityPair(true)
	if CheckAvailability(nil, reader) == nil || CheckAvailability(readerReq, nil) == nil ||
		CheckAvailability(readerReq, standby) == nil || CheckAvailability(standbyReq, reader) == nil {
		t.Fatal("accepted missing message or wrong role")
	}
	for _, change := range []func(*v1.AvailabilityRequest){
		func(r *v1.AvailabilityRequest) { r.Generation++ },
		func(r *v1.AvailabilityRequest) { r.Header.RequestId = "another" },
	} {
		req := proto.Clone(readerReq).(*v1.AvailabilityRequest)
		change(req)
		if CheckRequest(req) != nil || CheckAvailability(req, reader) == nil {
			t.Fatal("accepted replay across request or boot")
		}
	}
	for _, change := range []func(*v1.AvailabilityRequest){
		func(r *v1.AvailabilityRequest) { r.Header = nil },
		func(r *v1.AvailabilityRequest) { r.Header.Major++ },
		func(r *v1.AvailabilityRequest) { r.Generation = 0 },
		func(r *v1.AvailabilityRequest) { r.Header.RequestId = "bad/id" },
		func(r *v1.AvailabilityRequest) { r.Header.Profile = "" },
		func(r *v1.AvailabilityRequest) { r.Header.Nonce = make([]byte, 32) },
		func(r *v1.AvailabilityRequest) { r.Header.Proof = make([]byte, 32) },
		func(r *v1.AvailabilityRequest) { r.Header.Nonce, r.Header.Proof = make([]byte, 31), make([]byte, 32) },
		func(r *v1.AvailabilityRequest) { r.Header.Nonce, r.Header.Proof = make([]byte, 32), make([]byte, 33) },
		func(r *v1.AvailabilityRequest) { r.Header.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		req := proto.Clone(readerReq).(*v1.AvailabilityRequest)
		change(req)
		rejectAvailability(t, req, reader, req)
	}
}

func TestAvailabilityRejectsAmbiguousWire(t *testing.T) {
	req, a := availabilityPair(false)
	_, d := availabilityPair(true)
	message := func(field protowire.Number, body []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), body)
	}
	number := func(field protowire.Number, n uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), n)
	}
	wire := func(m proto.Message) []byte { return availabilityWire(t, m) }
	join := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	// Each duplicate carries a valid value. Decoding before checking the
	// wire would merge it away and conceal the ambiguity.
	for _, bad := range [][]byte{
		join(wire(req), number(2, req.Generation)),
		join(wire(req), number(3, 0)), // explicit default
		join(wire(req), number(3, 2)), // noncanonical boolean
		join(wire(req), []byte{0x18, 0x81, 0}),
		join(wire(req), message(3, []byte{1})),
		join(message(1, wire(req.Header)), wire(req)),
		join(wire(req), number(3, 1), number(3, 1)),
		join(wire(req), []byte{0x18, 0x80}),
	} {
		rejectAvailabilityBytes(t, req, bad, nil)
	}
	rejectAvailabilityBytes(t, req, join(wire(req), number(4, 1)), ErrUnknown)

	// Build nested records independently with correct length prefixes.
	base := proto.Clone(a).(*v1.Availability)
	base.Reader, base.EstimateMs = nil, 0
	prefix, suffix := wire(base), number(15, uint64(a.EstimateMs))
	reader := func(raw []byte) []byte { return join(prefix, message(13, raw), suffix) }
	last := func(raw []byte) []byte { return reader(join(number(1, uint64(a.Reader.Seeds)), message(2, raw))) }
	standby := func(raw []byte) []byte { return join(prefix, message(14, raw), suffix) }
	if !bytes.Equal(wire(a), last(wire(a.Reader.Last))) || !bytes.Equal(wire(d), standby(wire(d.Standby))) {
		t.Fatal("independent wire fixture drifted")
	}
	for _, bad := range [][]byte{
		join(wire(a), number(15, uint64(a.EstimateMs))),
		join(prefix, message(13, wire(a.Reader)), message(13, wire(a.Reader)), suffix),
		join(prefix, message(13, wire(a.Reader)), message(14, wire(d.Standby)), suffix),
		reader(join(wire(a.Reader), message(2, wire(a.Reader.Last)))),
		reader(join(wire(a.Reader), number(3, 1), number(3, 1))),
		reader(join(wire(a.Reader), number(4, 4), number(4, 4))),
		last(join(wire(a.Reader.Last), number(6, 1))),
		standby(join(wire(d.Standby), number(3, 6))),
		reader(join(number(1, 1<<32|13), message(2, wire(a.Reader.Last)))),
		reader([]byte{8, 0x8d, 0}),
		reader([]byte{8, 1, 18, 0x7f}),
		reader([]byte{0x0d, 1, 0, 0, 0}),
		wire(a)[:len(wire(a))-1],
	} {
		rejectAvailabilityBytes(t, a, bad, nil)
	}
	for _, bad := range [][]byte{
		join(wire(a), number(16, 1)),
		reader(join(wire(a.Reader), number(5, 1))),
		last(join(wire(a.Reader.Last), number(7, 1))),
		standby(join(wire(d.Standby), number(5, 1))),
	} {
		rejectAvailabilityBytes(t, a, bad, ErrUnknown)
	}
}

func TestAvailabilityPairedWindows(t *testing.T) {
	const start, cut, end, e = availabilityStart, availabilityCut, availabilityEnd, availabilityError
	const eligible = v1.Availability_WINDOW_ELIGIBLE
	// Either the projected monotonic estimate or wall reading may be first.
	// The possible interval must fit in the relevant half-open window.
	for _, tt := range []struct {
		low, high int64
		window    v1.Availability_Window
		mask      uint32
	}{
		{0, 0, v1.Availability_WINDOW_CLOCK_LOST, 0},
		{start + e - 1, start + e, v1.Availability_WINDOW_BEFORE_START, 0},
		{start + e, start + 2*e, eligible, 7},
		{cut - e - 1, cut - e - 1, eligible, 7},
		{cut - e - 1, cut - e, eligible, 6},
		{cut, cut, eligible, 6},
		{cut + e - 1, cut + e, eligible, 6},
		{cut + e, cut + e, eligible, 14},
		{end - e - 1, end - e - 1, eligible, 14},
		{end - e - 1, end - e, v1.Availability_WINDOW_CUTOFF, 0},
		{end + e - 1, end + e, v1.Availability_WINDOW_CUTOFF, 0},
		{end + e, end + e, v1.Availability_WINDOW_EXPIRED, 0},
	} {
		req, a := availabilityPair(false)
		a.Reader.Last = nil
		a.ObservedMs, a.EstimateMs = tt.low, tt.high
		for range 2 {
			a.ObservedMs, a.EstimateMs = a.EstimateMs, a.ObservedMs
			a.Window, a.Eligible = tt.window, tt.mask
			assertAvailability(t, req, a)
			for mask := uint32(0); mask < 16; mask++ {
				a.Eligible = mask
				if got := CheckAvailability(req, a) == nil; got != (mask == tt.mask) {
					t.Fatal("wrong eligible mask", tt, mask)
				}
			}
			a.Eligible = tt.mask
			for w := v1.Availability_WINDOW_UNSPECIFIED; w <= v1.Availability_WINDOW_BEFORE_START; w++ {
				a.Window = w
				if got := CheckAvailability(req, a) == nil; got != (w == tt.window) {
					t.Fatal("wrong time classification", tt, w)
				}
			}
		}
	}
	// The fixed profile has no handover and cannot name D.
	req, a := availabilityPair(false)
	a.Reader = &v1.ReaderStatus{Seeds: 7}
	a.HandoverMs, a.ClockErrorMs, a.CutoffMs = 0, 0, end
	a.ObservedMs, a.EstimateMs, a.Eligible = start, start, 7
	assertAvailability(t, req, a)
	a.Reader.Seeds = 8
	rejectAvailability(t, req, a, a)
	a.Reader.Seeds = 7
	a.ObservedMs, a.EstimateMs, a.Window, a.Eligible = end, end, v1.Availability_WINDOW_EXPIRED, 0
	assertAvailability(t, req, a)
}

func TestAvailabilityClockAndMetadata(t *testing.T) {
	for name, change := range map[string]func(*v1.Availability){
		"request":           func(a *v1.Availability) { a.RequestId = "bad/id" },
		"zero boot":         func(a *v1.Availability) { a.Generation = 0 },
		"short release":     func(a *v1.Availability) { a.ReleaseSha256 = a.ReleaseSha256[:31] },
		"zero activation":   func(a *v1.Availability) { a.ActivationSha256 = make([]byte, 32) },
		"equal pins":        func(a *v1.Availability) { a.ActivationSha256 = a.ReleaseSha256 },
		"missing role":      func(a *v1.Availability) { a.Reader = nil },
		"both roles":        func(a *v1.Availability) { _, d := availabilityPair(true); a.Standby = d.Standby },
		"unknown window":    func(a *v1.Availability) { a.Window = 99 },
		"unknown field":     func(a *v1.Availability) { a.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		"no issue":          func(a *v1.Availability) { a.IssuedMs = 0 },
		"no end":            func(a *v1.Availability) { a.ExpiresMs = 0 },
		"overflow expiry":   func(a *v1.Availability) { a.ExpiresMs = math.MaxInt64; a.CutoffMs = a.ExpiresMs - a.ClockErrorMs },
		"outside UTC":       func(a *v1.Availability) { a.ExpiresMs = 253402300800000; a.CutoffMs = a.ExpiresMs - a.ClockErrorMs },
		"cut at start":      func(a *v1.Availability) { a.HandoverMs = a.IssuedMs },
		"cut at end":        func(a *v1.Availability) { a.HandoverMs = a.ExpiresMs },
		"no handover":       func(a *v1.Availability) { a.HandoverMs = 0 },
		"zero skew":         func(a *v1.Availability) { a.ClockErrorMs = 0; a.CutoffMs = a.ExpiresMs },
		"negative skew":     func(a *v1.Availability) { a.ClockErrorMs = -1 },
		"wrong cutoff":      func(a *v1.Availability) { a.CutoffMs++ },
		"missing estimate":  func(a *v1.Availability) { a.EstimateMs = 0 },
		"missing wall":      func(a *v1.Availability) { a.ObservedMs = 0 },
		"drift":             func(a *v1.Availability) { a.EstimateMs = a.ObservedMs + a.ClockErrorMs + 1 },
		"lost but observed": func(a *v1.Availability) { a.Window = v1.Availability_WINDOW_CLOCK_LOST; a.Eligible = 0 },
		"extra member":      func(a *v1.Availability) { a.Eligible |= 1 << 31 },
	} {
		t.Run(name, func(t *testing.T) {
			req, a := availabilityPair(false)
			a.Reader.Last = nil
			change(a)
			rejectAvailability(t, req, a, a)
		})
	}
	// An operator's wide bound cannot hide a possible host suspension.
	req, a := availabilityPair(false)
	a.Reader.Last = nil
	a.ClockErrorMs, a.ExpiresMs = 86_400_000, 253402300799999
	a.HandoverMs = a.ExpiresMs - 2*a.ClockErrorMs - 1
	a.CutoffMs = a.ExpiresMs - a.ClockErrorMs
	a.ObservedMs, a.Eligible = a.IssuedMs+a.ClockErrorMs, 7
	a.EstimateMs = a.ObservedMs + 500
	assertAvailability(t, req, a)
	a.EstimateMs++
	rejectAvailability(t, req, a, a)
	a.EstimateMs = a.ObservedMs + 500
	a.ClockErrorMs++
	a.CutoffMs--
	a.ObservedMs++
	rejectAvailability(t, req, a, a)
}

func TestAvailabilityReaderEvidence(t *testing.T) {
	for name, change := range map[string]func(*v1.ReaderStatus){
		"foreign quarantine":              func(r *v1.ReaderStatus) { r.Quarantined = 16 },
		"foreign deferral":                func(r *v1.ReaderStatus) { r.Deferred = 2 },
		"conflicting decisions":           func(r *v1.ReaderStatus) { r.Deferred = 4; r.Quarantined = 4 },
		"empty seeds":                     func(r *v1.ReaderStatus) { r.Seeds = 0 },
		"foreign seed":                    func(r *v1.ReaderStatus) { r.Seeds |= 16 },
		"uninvited lookup":                func(r *v1.ReaderStatus) { r.Last.Lookups |= 2 },
		"uninvited query":                 func(r *v1.ReaderStatus) { r.Last.Queries |= 2 },
		"directory not attempted":         func(r *v1.ReaderStatus) { r.Last.Directory = 4 },
		"responder not attempted":         func(r *v1.ReaderStatus) { r.Last.Responder = 1 },
		"bad ordinal":                     func(r *v1.ReaderStatus) { r.Last.Responder = math.MaxUint32 },
		"unknown seed ordinal":            func(r *v1.ReaderStatus) { r.Last.Directory = 5 },
		"queries without checked listing": func(r *v1.ReaderStatus) { r.Last.Directory = 0 },
		"no responder":                    func(r *v1.ReaderStatus) { r.Last.Responder = 0 },
		"missing without responder":       func(r *v1.ReaderStatus) { r.Last.Outcome = v1.ReadObservation_OUTCOME_MISSING; r.Last.Responder = 0 },
		"failure with responder":          func(r *v1.ReaderStatus) { r.Last.Outcome = v1.ReadObservation_OUTCOME_DENIED },
		"unspecified outcome":             func(r *v1.ReaderStatus) { r.Last.Outcome = 0 },
		"unknown outcome":                 func(r *v1.ReaderStatus) { r.Last.Outcome = 99 },
		"zero completion":                 func(r *v1.ReaderStatus) { r.Last.CompletedMs = 0 },
		"future completion":               func(r *v1.ReaderStatus) { r.Last.CompletedMs = availabilityCut + 1001 },
		"unknown nested field":            func(r *v1.ReaderStatus) { r.Last.ProtoReflect().SetUnknown([]byte{0x38, 1}) },
	} {
		t.Run(name, func(t *testing.T) {
			req, a := availabilityPair(false)
			change(a.Reader)
			rejectAvailability(t, req, a, a)
		})
	}
	for _, outcome := range []v1.ReadObservation_Outcome{
		v1.ReadObservation_OUTCOME_CANCELED, v1.ReadObservation_OUTCOME_DEADLINE,
		v1.ReadObservation_OUTCOME_UNAVAILABLE, v1.ReadObservation_OUTCOME_DENIED,
	} {
		req, a := availabilityPair(false)
		a.Reader.Last.Outcome, a.Reader.Last.Responder = outcome, 0
		assertAvailability(t, req, a)
		a.Reader.Last.Directory, a.Reader.Last.Queries = 0, 0
		assertAvailability(t, req, a)
	}
}

func TestAvailabilityAttemptTimeAndClockLoss(t *testing.T) {
	req, a := availabilityPair(false)
	r := a.Reader.Last
	r.Responder, r.Queries, r.CompletedMs = 3, 4, availabilityCut+availabilityError-1
	assertAvailability(t, req, a)
	r.Lookups |= 8
	r.Directory = 4
	rejectAvailability(t, req, a, a)
	r.Lookups, r.Directory, r.Queries = 4, 3, 12
	rejectAvailability(t, req, a, a)
	r.CompletedMs++
	assertAvailability(t, req, a)
	a.Eligible, a.ObservedMs, a.EstimateMs, a.Window = 0, 0, 0, v1.Availability_WINDOW_CLOCK_LOST
	assertAvailability(t, req, a) // prior success may remain historical
	r.CompletedMs = 0
	rejectAvailability(t, req, a, a)
	r.Outcome, r.Responder = v1.ReadObservation_OUTCOME_DENIED, 0
	assertAvailability(t, req, a) // failure after loss has no trusted timestamp
	r.CompletedMs = -1
	rejectAvailability(t, req, a, a)
}

func TestAvailabilityHistoricalResponder(t *testing.T) {
	// A historical answer is checked at completion, independently of when
	// the operator asks for status. A directory can be older than a reply.
	const start, cut, end, e = availabilityStart, availabilityCut, availabilityEnd, availabilityError
	for _, tt := range []struct {
		responder uint32
		completed int64
		valid     bool
	}{
		{1, start + e - 1, false}, {1, start + e, true}, {1, cut - e - 1, true}, {1, cut - e, false},
		{2, cut, true}, {3, cut, true}, {4, cut + e - 1, false}, {4, cut + e, true},
		{4, end - e - 1, true}, {4, end - e, false}, {2, end - e, false},
	} {
		req, a := availabilityPair(false)
		a.ObservedMs, a.EstimateMs, a.Window, a.Eligible = end+e, end+e, v1.Availability_WINDOW_EXPIRED, 0
		a.Reader.Seeds = 15
		r := a.Reader.Last
		r.Queries, r.Responder, r.CompletedMs = 1<<(tt.responder-1), tt.responder, tt.completed
		for _, outcome := range []v1.ReadObservation_Outcome{v1.ReadObservation_OUTCOME_ANSWERED, v1.ReadObservation_OUTCOME_MISSING} {
			r.Outcome = outcome
			if tt.valid {
				assertAvailability(t, req, a)
			} else {
				rejectAvailability(t, req, a, a)
			}
		}
	}
}

func TestAvailabilityStandbyStages(t *testing.T) {
	const verified = availabilityCut + 100
	for _, tt := range []struct {
		stage            v1.StandbyStatus_Stage
		time             int64
		sources          uint32
		exhausted, valid bool
	}{
		{v1.StandbyStatus_STAGE_FETCHING, 0, 6, false, true},
		{v1.StandbyStatus_STAGE_FETCHING, verified, 6, false, false},
		{v1.StandbyStatus_STAGE_FETCHING, 0, 6, true, false},
		{v1.StandbyStatus_STAGE_WAITING_SOURCES, 0, 2, true, true},
		{v1.StandbyStatus_STAGE_WAITING_SOURCES, 0, 4, true, true},
		{v1.StandbyStatus_STAGE_WAITING_SOURCES, 0, 6, false, false},
		{v1.StandbyStatus_STAGE_WAITING_SOURCES, 0, 0, true, false},
		{v1.StandbyStatus_STAGE_WAITING_SOURCES, verified, 6, true, false},
		{v1.StandbyStatus_STAGE_WAITING_CAPACITY, 0, 6, false, true},
		{v1.StandbyStatus_STAGE_WAITING_CAPACITY, verified, 0, false, true},
		{v1.StandbyStatus_STAGE_WAITING_CAPACITY, 0, 6, true, false},
		{v1.StandbyStatus_STAGE_RETAINED, verified, 0, false, true},
		{v1.StandbyStatus_STAGE_RETAINED, availabilityStart + availabilityError - 1, 0, false, false},
		{v1.StandbyStatus_STAGE_RETAINED, availabilityStart + availabilityError, 0, false, true},
		{v1.StandbyStatus_STAGE_RETAINED, 0, 6, false, false},
		{v1.StandbyStatus_STAGE_PUBLISHED, verified, 6, false, true},
		{v1.StandbyStatus_STAGE_PUBLISHED, availabilityCut + availabilityError - 1, 6, false, false},
		{v1.StandbyStatus_STAGE_PUBLISHED, availabilityCut + availabilityError, 6, false, true},
		{v1.StandbyStatus_STAGE_PUBLISHED, 0, 6, false, false},
		{v1.StandbyStatus_STAGE_PUBLISHED, -1, 6, false, false},
		{v1.StandbyStatus_STAGE_PUBLISHED, availabilityCut + 1001, 6, false, false},
		{v1.StandbyStatus_STAGE_UNAVAILABLE, verified, 0, false, true},
		{v1.StandbyStatus_STAGE_UNAVAILABLE, 0, 6, true, true},
		{v1.StandbyStatus_STAGE_UNSPECIFIED, 0, 6, false, false},
		{99, 0, 6, false, false},
	} {
		req, a := availabilityPair(true)
		a.Standby = &v1.StandbyStatus{Stage: tt.stage, VerifiedMs: tt.time, Sources: tt.sources, Exhausted: tt.exhausted}
		if got := CheckAvailability(req, a) == nil; got != tt.valid {
			t.Fatal("wrong standby stage classification", tt)
		}
		if tt.valid {
			assertAvailability(t, req, a)
		} else {
			rejectAvailability(t, req, a, a)
		}
	}
}

func TestAvailabilityStandbyScope(t *testing.T) {
	for _, sources := range []uint32{1, 8, 7, 14, 16, 1 << 31} {
		req, a := availabilityPair(true)
		a.Standby.Sources = sources
		rejectAvailability(t, req, a, a)
	}
	req, a := availabilityPair(true)
	a.HandoverMs, a.ClockErrorMs, a.CutoffMs = 0, 0, a.ExpiresMs
	a.EstimateMs, a.Eligible, a.Standby.Stage = a.ObservedMs, 7, v1.StandbyStatus_STAGE_RETAINED
	rejectAvailability(t, req, a, a)
	req, a = availabilityPair(true)
	a.HandoverMs = a.ExpiresMs - 2*a.ClockErrorMs
	a.Eligible, a.Standby.Stage = 7, v1.StandbyStatus_STAGE_RETAINED
	rejectAvailability(t, req, a, a)
	a.HandoverMs--
	assertAvailability(t, req, a)
	for _, pair := range []struct {
		wall, estimate int64
		window         v1.Availability_Window
		mask           uint32
	}{
		{availabilityCut - 100, availabilityCut - 100, v1.Availability_WINDOW_ELIGIBLE, 7},
		{availabilityCut + 40, availabilityCut + 39, v1.Availability_WINDOW_ELIGIBLE, 6},
		{availabilityEnd - 40, availabilityEnd - 40, v1.Availability_WINDOW_CUTOFF, 0},
		{availabilityEnd + 40, availabilityEnd + 40, v1.Availability_WINDOW_EXPIRED, 0},
		{0, 0, v1.Availability_WINDOW_CLOCK_LOST, 0},
	} {
		req, a := availabilityPair(true)
		a.ObservedMs, a.EstimateMs, a.Window, a.Eligible = pair.wall, pair.estimate, pair.window, pair.mask
		a.Standby.VerifiedMs = availabilityCut - 200
		rejectAvailability(t, req, a, a) // D cannot be published yet or any more.
		a.Standby.Stage = v1.StandbyStatus_STAGE_RETAINED
		if pair.mask != 0 {
			assertAvailability(t, req, a)
		} else {
			rejectAvailability(t, req, a, a)
		}
		// Local past verification is still meaningful after losing eligibility.
		a.Standby.Stage = v1.StandbyStatus_STAGE_UNAVAILABLE
		assertAvailability(t, req, a)
		a.Standby.VerifiedMs = a.CutoffMs
		rejectAvailability(t, req, a, a)
	}
}
