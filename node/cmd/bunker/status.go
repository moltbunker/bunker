package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func (o *controlOptions) showStatus(ctx context.Context, client pb.ControlClient, req *pb.StatusRequest, out *json.Encoder) error {
	if o.activity {
		snapshot, err := client.GetActivity(ctx, req)
		if err != nil {
			return controlError(err)
		}
		return o.writeSnapshot(out, req.Header.Profile, snapshot)
	}
	snapshot, err := client.GetStatus(ctx, req)
	if err != nil {
		return controlError(err)
	}
	return writeStatus(out, req.Header.Profile, snapshot)
}

func showProviderStatus(ctx context.Context, client pb.ControlClient, req *pb.StatusRequest, out *json.Encoder) error {
	s, err := client.GetProviderStatus(ctx, req)
	if err != nil {
		return controlError(err)
	}
	if rpc.CheckProviderStatus(s) != nil || s.Profile != req.Header.Profile {
		return errReply
	}
	return emit(out, struct {
		Profile                   string `json:"profile"`
		Generation                uint64 `json:"generation,string"`
		Reason                    string `json:"reason"`
		MaxJobs                   uint32 `json:"max_jobs"`
		MemoryBytes               uint64 `json:"memory_bytes,string"`
		StorageBytes              uint64 `json:"storage_bytes,string"`
		TrafficBytesPerSecond     uint64 `json:"traffic_bytes_per_second,string"`
		HeldJobs                  uint32 `json:"held_jobs"`
		HeldMemoryBytes           uint64 `json:"held_memory_bytes,string"`
		HeldStorageBytes          uint64 `json:"held_storage_bytes,string"`
		HeldTrafficBytesPerSecond uint64 `json:"held_traffic_bytes_per_second,string"`
	}{
		s.Profile, s.Generation, s.Reason, s.MaxJobs, s.MemoryBytes, s.StorageBytes, s.TrafficBytesPerSecond,
		s.HeldJobs, s.HeldMemoryBytes, s.HeldStorageBytes, s.HeldTrafficBytesPerSecond,
	})
}

func (o *controlOptions) watchStatus(ctx context.Context, client pb.ControlClient, req *pb.WatchRequest, out *json.Encoder) error {
	var recv func() (*pb.Activity, error)
	if o.activity {
		stream, err := client.WatchActivity(ctx, req)
		if err != nil {
			return controlError(err)
		}
		recv = stream.Recv
	} else {
		stream, err := client.Watch(ctx, req)
		if err != nil {
			return controlError(err)
		}
		recv = func() (*pb.Activity, error) {
			s, err := stream.Recv()
			return &pb.Activity{Status: s}, err
		}
	}
	var previous *pb.Status
	for {
		snapshot, err := recv()
		if errors.Is(err, io.EOF) && previous != nil {
			return nil
		}
		if err != nil {
			return controlError(err)
		}
		// The first complete snapshot may reset a stale resume position.
		// A subsequent boot requires its own challenge and stream.
		s := snapshot.GetStatus()
		if previous != nil && (s.GetGeneration() != previous.Generation || s.GetCursor() <= previous.Cursor) {
			return errReply
		}
		if err := o.writeSnapshot(out, req.Header.Profile, snapshot); err != nil {
			return err
		}
		if o.once {
			return nil
		}
		previous = s
	}
}

func writeStatus(out *json.Encoder, profile string, s *pb.Status) error {
	return controlOptions{}.writeSnapshot(out, profile, &pb.Activity{Status: s})
}

func (o controlOptions) writeSnapshot(out *json.Encoder, profile string, snapshot *pb.Activity) error {
	s := snapshot.GetStatus()
	if s.GetMajor() != rpc.Major || s.Profile != profile || s.Generation == 0 ||
		s.State == pb.Status_STATE_UNSPECIFIED || rpc.CheckKnown(snapshot) != nil {
		return errReply
	}
	// Legacy snapshots count all occupied slots. Only a single, authenticated
	// activity snapshot can distinguish reservations from running jobs.
	jobs := s.ActiveJobs
	var reserved *uint32
	if o.activity {
		if snapshot.ReservedSlots > jobs || snapshot.ReservedSlots > 256 {
			return errReply
		}
		jobs -= snapshot.ReservedSlots
		reserved = &snapshot.ReservedSlots
	}
	return emit(out, struct {
		Major        uint32  `json:"major"`
		Profile      string  `json:"profile"`
		Generation   uint64  `json:"generation,string"`
		Cursor       uint64  `json:"cursor,string"`
		State        string  `json:"state"`
		Jobs         uint32  `json:"activeJobs"`
		Reserved     *uint32 `json:"reservedSlots,omitempty"`
		Peers        uint32  `json:"connectedPeers"`
		Capabilities uint32  `json:"capabilities"`
	}{s.Major, s.Profile, s.Generation, s.Cursor, s.State.String(), jobs, reserved, s.ConnectedPeers, s.Capabilities})
}
