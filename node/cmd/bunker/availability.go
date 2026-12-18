package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func (o *controlOptions) bindAvailability(cmd *cobra.Command, timeout time.Duration) {
	cmd.Long = cmd.Short + ". Supply the generation from bunker status. This read contacts no peers. " +
		"A, B, C and D follow signed schedule order. Eligibility describes the schedule only. " +
		"Quarantined peers have conflicting signed receipts. Deferred peers remain fallbacks after a local probe failed. " +
		"Lookups and queries show attempted peers. A directory or responder names a checked reply. " +
		"An earlier reply or local standby verification cannot establish current service."
	bindUniqueString(cmd, "generation", "Expected daemon generation (required)", &o.generation)
	cmd.Flags().BoolFunc("standby", "Read the local standby instead of the local reader", func(value string) error {
		if value != "true" || o.standby {
			return errArguments
		}
		o.standby = true
		return nil
	})
	o.timeout = timeout
	cmd.Flags().Var(&placementDeadline{Duration: &o.timeout}, "timeout", "Total command deadline, up to 1m")
}

func showAvailability(ctx context.Context, client pb.ControlClient, req *pb.AvailabilityRequest, out *json.Encoder) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rpc.CheckRequest(req) != nil {
		return errArguments
	}
	reply, err := client.GetAvailability(ctx, req)
	if err != nil {
		return controlError(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeAvailability(out, req, reply)
}

// Keep zero observations distinguishable from measured values. The mask
// order is the signed schedule order, including D in the fourth position.
func writeAvailability(out *json.Encoder, req *pb.AvailabilityRequest, reply *pb.Availability) error {
	if rpc.CheckAvailability(req, reply) != nil {
		return errReply
	}
	const members = "ABCD"
	mask := func(bits uint32) []string {
		names := make([]string, 0, len(members))
		for i := range members {
			if bits&(1<<i) != 0 {
				names = append(names, members[i:i+1])
			}
		}
		return names
	}
	ordinal := func(index uint32) *string {
		if index == 0 || index > uint32(len(members)) {
			return nil
		}
		name := members[index-1 : index]
		return &name
	}
	observed := func(ms int64) *int64 {
		if ms == 0 {
			return nil
		}
		return &ms
	}

	type observation struct {
		CompletedMS *int64   `json:"completed_ms,string"`
		Lookups     []string `json:"lookups"`
		Queries     []string `json:"queries"`
		Directory   *string  `json:"directory"`
		Responder   *string  `json:"responder"`
		Outcome     string   `json:"outcome"`
	}
	type reader struct {
		Seeds         []string     `json:"seeds"`
		EligibleSeeds []string     `json:"eligible_seeds"`
		Last          *observation `json:"last"`
		Quarantined   []string     `json:"quarantined,omitempty"`
		Deferred      []string     `json:"deferred,omitempty"`
	}
	type standby struct {
		Stage      string   `json:"stage"`
		VerifiedMS *int64   `json:"verified_ms,string"`
		Sources    []string `json:"sources"`
		Exhausted  bool     `json:"exhausted"`
	}
	result := struct {
		RequestID    string   `json:"request_id"`
		Generation   uint64   `json:"generation,string"`
		Release      string   `json:"release_sha256"`
		Activation   string   `json:"activation_sha256"`
		ObservedMS   *int64   `json:"observed_ms,string"`
		EstimateMS   *int64   `json:"estimate_ms,string"`
		IssuedMS     int64    `json:"issued_ms,string"`
		HandoverMS   *int64   `json:"handover_ms,string"`
		ExpiresMS    int64    `json:"expires_ms,string"`
		ClockErrorMS int64    `json:"clock_error_ms,string"`
		CutoffMS     int64    `json:"cutoff_ms,string"`
		Eligible     []string `json:"eligible"`
		Window       string   `json:"window"`
		Reader       *reader  `json:"reader,omitempty"`
		Standby      *standby `json:"standby,omitempty"`
	}{
		RequestID: reply.RequestId, Generation: reply.Generation,
		Release: hex.EncodeToString(reply.ReleaseSha256), Activation: hex.EncodeToString(reply.ActivationSha256),
		ObservedMS: observed(reply.ObservedMs), EstimateMS: observed(reply.EstimateMs),
		IssuedMS: reply.IssuedMs, HandoverMS: observed(reply.HandoverMs), ExpiresMS: reply.ExpiresMs,
		ClockErrorMS: reply.ClockErrorMs, CutoffMS: reply.CutoffMs, Eligible: mask(reply.Eligible),
		Window: strings.ToLower(strings.TrimPrefix(reply.Window.String(), "WINDOW_")),
	}
	if r := reply.Reader; r != nil {
		result.Reader = &reader{Seeds: mask(r.Seeds), EligibleSeeds: mask(r.Seeds & reply.Eligible), Quarantined: mask(r.Quarantined), Deferred: mask(r.Deferred)}
		if last := r.Last; last != nil {
			result.Reader.Last = &observation{
				CompletedMS: observed(last.CompletedMs), Lookups: mask(last.Lookups), Queries: mask(last.Queries),
				Directory: ordinal(last.Directory), Responder: ordinal(last.Responder),
				Outcome: strings.ToLower(strings.TrimPrefix(last.Outcome.String(), "OUTCOME_")),
			}
		}
	} else if s := reply.Standby; s != nil {
		result.Standby = &standby{
			Stage:      strings.ToLower(strings.TrimPrefix(s.Stage.String(), "STAGE_")),
			VerifiedMS: observed(s.VerifiedMs), Sources: mask(s.Sources), Exhausted: s.Exhausted,
		}
	}
	return emit(out, result)
}
