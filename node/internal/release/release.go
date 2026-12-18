package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

const componentHeader = "\x00asm\x0d\x00\x01\x00"

// MaxComponent is the fixed size limit of the paper profile.
const MaxComponent = 2 << 20

func (b body) matches(p manifest.Plan) bool {
	if !p.PaperProfile() || !slices.Contains(p.Author.RequestableEffects, "propose-release") ||
		b.Domain != domain || b.Version != 1 || b.Network != p.Network.Alias ||
		!records.ValidIssuer(b.Owner[:]) || b.Agent == ([32]byte{}) || b.Generation == 0 ||
		b.Generation > math.MaxInt64 || (b.Generation == 1) != (b.Previous == [32]byte{}) ||
		b.Evidence == ([32]byte{}) || b.Component == ([32]byte{}) ||
		b.Size < uint32(len(componentHeader)) || b.Size > MaxComponent ||
		len(b.Chunks) != int((b.Size+artifacts.ChunkSize-1)/artifacts.ChunkSize) ||
		slices.Contains(b.Chunks, [32]byte{}) || hex.EncodeToString(b.World[:]) != witSHA ||
		hex.EncodeToString(b.Corpus[:]) != corpusSHA || b.Name != p.Name ||
		b.Protocol != p.Network.Protocol || !slices.Equal(b.Routes, p.Network.PublicRoutes) ||
		b.Limits != p.Service.Limits || b.Issued <= 0 || b.Expires <= b.Issued ||
		b.Expires > math.MaxInt64/1000 || uint64(b.Expires-b.Issued) > p.Placement.DurationSeconds {
		return false
	}
	raw, err := p.Canonical()
	return err == nil && b.Plan == sha256.Sum256(raw)
}

// ForReview constructs an unsigned payload. It does not assert anything
// about the build, or whether the owner should trust the evidence.
func ForReview(ctx context.Context, p manifest.Plan, r Review, component []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(component) > MaxComponent || !bytes.HasPrefix(component, []byte(componentHeader)) {
		return nil, ErrInvalid
	}
	plan, err := p.Canonical()
	if err != nil {
		return nil, ErrInvalid
	}
	b := body{Domain: domain, Version: 1, Network: p.Network.Alias, Owner: r.Owner, Agent: r.Agent, Generation: r.Generation,
		Previous: r.Previous, Plan: sha256.Sum256(plan), Evidence: r.Evidence, Component: sha256.Sum256(component), Size: uint32(len(component)),
		Name: p.Name, Protocol: p.Network.Protocol, Routes: p.Network.PublicRoutes, Limits: p.Service.Limits, Issued: r.Issued, Expires: r.Expires}
	if _, err := hex.Decode(b.World[:], []byte(witSHA)); err != nil {
		return nil, ErrInvalid
	}
	if _, err := hex.Decode(b.Corpus[:], []byte(corpusSHA)); err != nil {
		return nil, ErrInvalid
	}
	for chunk := range slices.Chunk(component, artifacts.ChunkSize) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.Chunks = append(b.Chunks, sha256.Sum256(chunk))
	}
	if !b.matches(p) {
		return nil, ErrInvalid
	}
	return records.Canonical(b)
}

// openBody authenticates the exact pinned record. Only Verify may turn
// that record into a Verified release after checking its validity window.
func openBody(p manifest.Plan, pin Pin, envelope []byte) (body, error) {
	if len(envelope) > MaxEnvelope || pin.Digest == ([32]byte{}) {
		return body{}, ErrInvalid
	}
	b, err := records.OpenTyped[body](envelope, pin.Owner[:])
	if err != nil || b.Network != pin.Network || b.Owner != pin.Owner || b.Agent != pin.Agent ||
		b.Generation != pin.Generation || !b.matches(p) {
		return body{}, ErrInvalid
	}
	raw, err := records.Canonical(b)
	if err != nil || len(raw) > 8192 || sha256.Sum256(raw) != pin.Digest {
		return body{}, ErrInvalid
	}
	return b, nil
}

// Verify checks exact scope and a caller-supplied trusted generation and
// release ID. A valid signature on a stale or competing fork is insufficient.
func Verify(ctx context.Context, p manifest.Plan, pin Pin, envelope []byte, now time.Time) (Verified, error) {
	if err := ctx.Err(); err != nil {
		return Verified{}, err
	}
	b, err := openBody(p, pin, envelope)
	if err != nil {
		return Verified{}, err
	}
	v := Verified{pin: pin, record: b, placement: p.Placement,
		canStart: slices.Contains(p.Author.RequestableEffects, "start-service")}
	if err := v.Valid(pin, now); err != nil {
		return Verified{}, err
	}
	if err := ctx.Err(); err != nil {
		return Verified{}, err
	}
	return v, nil
}

func (v Verified) Valid(pin Pin, now time.Time) error {
	if v.pin.Digest == ([32]byte{}) || v.pin != pin || now.Unix() < v.record.Issued || now.Unix() >= v.record.Expires {
		return ErrInvalid
	}
	return nil
}

func (v Verified) Pin() Pin { return v.pin }

// CheckApproval ensures the signed release passed to the owner authority
// covers exactly this verified body. The caller must also check Valid.
func (v Verified) CheckApproval(envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > MaxEnvelope || v.pin.Digest == [32]byte{} {
		return ErrInvalid
	}
	raw, err := records.Canonical(v.record)
	if err != nil || sha256.Sum256(raw) != v.pin.Digest || records.Verify(envelope, v.pin.Owner[:], raw) != nil {
		return ErrInvalid
	}
	return nil
}
func (v Verified) PlanDigest() [32]byte          { return v.record.Plan }
func (v Verified) Previous() [32]byte            { return v.record.Previous }
func (v Verified) Placement() manifest.Placement { return v.placement }

// CanStart checks the signed plan's requestable effects only. A matching
// activation and an explicit provider grant are required to serve.
func (v Verified) CanStart() bool          { return v.canStart }
func (v Verified) Evidence() [32]byte      { return v.record.Evidence }
func (v Verified) Component() [32]byte     { return v.record.Component }
func (v Verified) Size() uint32            { return v.record.Size }
func (v Verified) Chunks() [][32]byte      { return slices.Clone(v.record.Chunks) }
func (v Verified) Limits() manifest.Limits { return v.record.Limits }
func (v Verified) Issued() int64           { return v.record.Issued }
func (v Verified) Expires() int64          { return v.record.Expires }

func (v Verified) ChunkSize(index uint32) (uint32, error) {
	if uint64(index) >= uint64(len(v.record.Chunks)) {
		return 0, ErrInvalid
	}
	return min(artifacts.ChunkSize, v.record.Size-index*artifacts.ChunkSize), nil
}

func (v Verified) CheckChunk(index uint32, data []byte) error {
	size, err := v.ChunkSize(index)
	if err != nil || len(data) != int(size) || sha256.Sum256(data) != v.record.Chunks[index] {
		return ErrInvalid
	}
	return nil
}

// CheckContent checks the entire portable file and ordered chunk commitments.
// The actual isolated validator must still inspect imports and run the corpus.
func (v Verified) CheckContent(data []byte) error {
	if len(data) != int(v.record.Size) || !bytes.HasPrefix(data, []byte(componentHeader)) ||
		sha256.Sum256(data) != v.record.Component {
		return ErrInvalid
	}
	for i := range v.record.Chunks {
		start := i * artifacts.ChunkSize
		if err := v.CheckChunk(uint32(i), data[start:min(len(data), start+artifacts.ChunkSize)]); err != nil {
			return err
		}
	}
	return nil
}
