package workload

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/records"
)

const network = "synthetic-network"

var (
	agentID = AgentID(sha256.Sum256([]byte("disposable agent")))
	jobID   = JobID(sha256.Sum256([]byte("disposable job")))
	input   = sha256.Sum256([]byte("validated invocation"))
	result  = sha256.Sum256([]byte("validated result"))
)

func handles(t *testing.T) (*Agent, *Job) {
	t.Helper()
	agent, err := NewAgent(network, agentID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	job, err := NewJob(network, agentID, jobID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = job.Close() })
	return agent, job
}

func TestAgentRecord(t *testing.T) {
	agent, job := handles(t)
	other, _ := handles(t)
	pub, recipient := agent.Public(), agent.Recipient()
	if bytes.Equal(pub, recipient[:]) || bytes.Equal(pub, job.Public()) ||
		bytes.Equal(pub, other.Public()) || recipient == other.Recipient() {
		t.Fatal("identities share key material")
	}
	if agent.state.encryption.Curve() != ecdh.X25519() ||
		!bytes.Equal(agent.state.encryption.PublicKey().Bytes(), recipient[:]) {
		t.Fatal("recipient key mismatch")
	}
	agent.Public()[0] ^= 1
	copyOfRecipient := agent.Recipient()
	copyOfRecipient[0] ^= 1
	if !bytes.Equal(agent.Public(), pub) || agent.Recipient() != recipient {
		t.Fatal("mutable public identity")
	}
	raw, err := agent.SignRecord()
	if err != nil || VerifyRecord(raw, pub, network, agentID, recipient) != nil {
		t.Fatal("rejected authentic binding")
	}
	// Independently assemble the wire fields, with identifiers as byte strings.
	expected, err := records.Canonical(map[int]any{
		1: "bunker/agent-key-binding", 2: 1, 3: network, 4: []byte(pub), 5: agentID[:], 6: recipient[:],
	})
	if err != nil || records.Verify(raw, pub, expected) != nil {
		t.Fatal("agent wire profile changed")
	}
	for i, err := range []error{
		VerifyRecord(raw, nil, network, agentID, recipient),
		VerifyRecord(raw, make(ed25519.PublicKey, 32), network, agentID, recipient),
		VerifyRecord(raw, other.Public(), network, agentID, recipient),
		VerifyRecord(raw, pub, "elsewhere", agentID, recipient),
		VerifyRecord(raw, pub, network, AgentID{1}, recipient),
		VerifyRecord(raw, pub, network, agentID, other.Recipient()),
		VerifyRecord(raw, pub, network, agentID, RecipientKey{}),
		VerifyResult(raw, pub, network, agentID, jobID, input, result),
		records.VerifyPlan(raw, pub, network, input, time.Unix(1, 0)),
	} {
		if err == nil {
			t.Fatalf("accepted misbound agent claim %d", i)
		}
	}
}

func TestJobRecord(t *testing.T) {
	agent, job := handles(t)
	_, other := handles(t)
	pub := job.Public()
	job.Public()[0] ^= 1
	if bytes.Equal(pub, other.Public()) || !bytes.Equal(pub, job.Public()) {
		t.Fatal("job identity reused or mutable")
	}
	if _, err := job.SignResult(input, [32]byte{}); !errors.Is(err, ErrScope) {
		t.Fatal("accepted absent result")
	}
	owned := job.state.signing
	raw, err := job.SignResult(input, result)
	if err != nil || VerifyResult(raw, pub, network, agentID, jobID, input, result) != nil {
		t.Fatal("rejected authentic job result")
	}
	if job.state.signing != nil || !bytes.Equal(owned, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("job signing bytes retained after first accepted claim")
	}
	expected, err := records.Canonical(map[int]any{
		1: "bunker/job-result", 2: 1, 3: network, 4: []byte(pub), 5: agentID[:], 6: jobID[:], 7: input[:], 8: result[:],
	})
	if err != nil || records.Verify(raw, pub, expected) != nil {
		t.Fatal("job wire profile changed")
	}
	for i, err := range []error{
		VerifyResult(raw, nil, network, agentID, jobID, input, result),
		VerifyResult(raw, agent.Public(), network, agentID, jobID, input, result),
		VerifyResult(raw, other.Public(), network, agentID, jobID, input, result),
		VerifyResult(raw, pub, "elsewhere", agentID, jobID, input, result),
		VerifyResult(raw, pub, network, AgentID{1}, jobID, input, result),
		VerifyResult(raw, pub, network, agentID, JobID{1}, input, result),
		VerifyResult(raw, pub, network, agentID, jobID, [32]byte{1}, result),
		VerifyResult(raw, pub, network, agentID, jobID, input, [32]byte{1}),
		VerifyRecord(raw, pub, network, agentID, agent.Recipient()),
	} {
		if err == nil {
			t.Fatalf("accepted misbound job claim %d", i)
		}
	}
	for _, changed := range [][2][32]byte{{result, input}, {input, input}, {result, result}} {
		if b, err := job.SignResult(changed[0], changed[1]); b != nil || !errors.Is(err, ErrConflict) {
			t.Fatal("signed a contradictory claim")
		}
	}
	first := bytes.Clone(raw)
	raw[0] ^= 1
	retry, err := job.SignResult(input, result)
	if err != nil || !bytes.Equal(retry, first) {
		t.Fatal("non-idempotent job retry")
	}
	retry[0] ^= 1
	again, err := job.SignResult(input, result)
	if err != nil || !bytes.Equal(again, first) {
		t.Fatal("mutable cached job result")
	}
}

func TestRejectMalformedAndUnsupportedClaims(t *testing.T) {
	a, j := handles(t)
	raw, err := j.SignResult(input, result)
	if err != nil {
		t.Fatal(err)
	}
	forged := bytes.Clone(raw)
	forged[len(forged)-1] ^= 1
	for _, b := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), forged, make([]byte, records.MaxRecordBytes+1)} {
		if VerifyResult(b, j.Public(), network, agentID, jobID, input, result) == nil {
			t.Fatal("accepted malformed envelope")
		}
	}
	// Even correctly signed records are invalid in the wrong domain or version.
	for _, kind := range []string{"domain", "major", "extra", "recipient"} {
		public := a.Public()
		recipient := a.Recipient()
		fields := map[int]any{1: agentDomain, 2: major, 3: network, 4: []byte(public), 5: agentID[:], 6: recipient[:]}
		switch kind {
		case "domain":
			fields[1] = jobDomain
		case "major":
			fields[2] = major + 1
		case "extra":
			fields[7] = true
		case "recipient":
			fields[6] = input[:]
		}
		payload, err := records.Canonical(fields)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := records.Seal(a.state.signing, payload)
		if err != nil {
			t.Fatal(err)
		}
		if VerifyRecord(raw, public, network, agentID, recipient) == nil {
			t.Fatalf("accepted altered %s", kind)
		}
	}
}

func TestMissingScopeAndLockedHandles(t *testing.T) {
	for _, id := range []string{"", "../net", strings.Repeat("x", 65)} {
		if a, err := NewAgent(id, agentID); a != nil || !errors.Is(err, ErrScope) {
			t.Fatal("accepted invalid agent network")
		}
		if j, err := NewJob(id, agentID, jobID); j != nil || !errors.Is(err, ErrScope) {
			t.Fatal("accepted invalid job network")
		}
	}
	if _, err := NewAgent(network, AgentID{}); !errors.Is(err, ErrScope) {
		t.Fatal("accepted unset agent")
	}
	if _, err := NewJob(network, agentID, JobID{}); !errors.Is(err, ErrScope) {
		t.Fatal("accepted unset job")
	}
	if _, err := NewJob(network, AgentID{}, jobID); !errors.Is(err, ErrScope) {
		t.Fatal("accepted job with unset agent")
	}
	for _, a := range []*Agent{nil, {}} {
		if b, err := a.SignRecord(); b != nil || !errors.Is(err, ErrLocked) || a.Public() != nil ||
			a.Recipient() != (RecipientKey{}) || a.Close() != nil {
			t.Fatal("invalid agent usable")
		}
	}
	for _, j := range []*Job{nil, {}} {
		if b, err := j.SignResult(input, result); b != nil || !errors.Is(err, ErrLocked) || j.Public() != nil ||
			j.Close() != nil {
			t.Fatal("invalid job usable")
		}
	}
}

func TestRedactionAndClose(t *testing.T) {
	a, j := handles(t)
	secrets := [][]byte{a.state.signing[:32], j.state.signing[:32], a.state.encryption.Bytes()}
	defer clear(secrets[2])
	for _, key := range []any{a, *a, j, *j} {
		if _, ok := key.(crypto.Signer); ok {
			t.Fatal("general signer exposed")
		}
		if _, ok := key.(crypto.Decrypter); ok {
			t.Fatal("decryption exposed")
		}
		data, err := json.Marshal(key)
		if err != nil || string(data) != "{}" {
			t.Fatal("key serialized")
		}
		var buf bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&buf, nil))
		log.Info("test", "key", key)
		fmt.Fprintf(&buf, "%v %+v %#v %x", key, key, key, key)
		if !strings.Contains(buf.String(), "redacted") || strings.Contains(buf.String(), network) {
			t.Fatal("unredacted key metadata")
		}
		for _, secret := range secrets {
			if bytes.Contains(buf.Bytes(), secret) || strings.Contains(buf.String(), hex.EncodeToString(secret)) ||
				strings.Contains(buf.String(), fmt.Sprint(secret)) {
				t.Fatal("secret in logs")
			}
		}
	}
	copyAgent, copyJob := *a, *j
	if copyAgent.Close() != nil || copyJob.Close() != nil || a.Close() != nil || j.Close() != nil {
		t.Fatal("non-idempotent close")
	}
	if a.state.encryption != nil || !bytes.Equal(secrets[0], make([]byte, 32)) || !bytes.Equal(secrets[1], make([]byte, 32)) {
		t.Fatal("owned key material retained")
	}
	if b, err := a.SignRecord(); b != nil || !errors.Is(err, ErrLocked) {
		t.Fatal("copied agent bypassed lock")
	}
	if b, err := j.SignResult(input, result); b != nil || !errors.Is(err, ErrLocked) {
		t.Fatal("copied job bypassed lock")
	}
}

func TestConcurrentClaimsAndClose(t *testing.T) {
	a, j := handles(t)
	ap, jp, recipient := a.Public(), j.Public(), a.Recipient()
	const attempts = 24
	start := make(chan struct{})
	accepted := make(chan [32]byte, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Go(func() {
			candidate := result
			candidate[0] ^= byte(i % 2)
			<-start
			raw, err := j.SignResult(input, candidate)
			if errors.Is(err, ErrConflict) && raw == nil {
				return
			}
			if err != nil || VerifyResult(raw, j.Public(), network, agentID, jobID, input, candidate) != nil {
				t.Error("unexpected concurrent result")
				return
			}
			accepted <- candidate
		})
	}
	close(start)
	wg.Wait()
	close(accepted)
	if len(accepted) != attempts/2 {
		t.Fatalf("accepted %d concurrent results", len(accepted))
	}
	winner := <-accepted
	for claim := range accepted {
		if claim != winner {
			t.Fatal("signed both conflicting results")
		}
	}

	barrier := make(chan struct{})
	for i := range attempts {
		wg.Go(func() {
			<-barrier
			if i%4 == 0 {
				if a.Close() != nil || j.Close() != nil {
					t.Error("close failed")
				}
				return
			}
			raw, err := a.SignRecord()
			if err == nil {
				if VerifyRecord(raw, ap, network, agentID, recipient) != nil {
					t.Error("corrupt concurrent binding")
				}
			} else if !errors.Is(err, ErrLocked) || raw != nil {
				t.Error("unexpected agent error")
			}
			raw, err = j.SignResult(input, winner)
			if err == nil {
				if VerifyResult(raw, jp, network, agentID, jobID, input, winner) != nil {
					t.Error("corrupt concurrent result")
				}
			} else if !errors.Is(err, ErrLocked) || raw != nil {
				t.Error("unexpected job error")
			}
			if !bytes.Equal(a.Public(), ap) || a.Recipient() != recipient || !bytes.Equal(j.Public(), jp) {
				t.Error("public identity changed")
			}
		})
	}
	close(barrier)
	wg.Wait()
	if _, err := a.SignRecord(); !errors.Is(err, ErrLocked) {
		t.Fatal("agent remained open")
	}
	if _, err := j.SignResult(input, winner); !errors.Is(err, ErrLocked) {
		t.Fatal("job remained open")
	}
}
