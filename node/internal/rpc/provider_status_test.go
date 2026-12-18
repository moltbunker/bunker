package rpc

import (
	"bytes"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestProviderStatusCodec(t *testing.T) {
	original := &v1.ProviderStatus{Profile: "owner", Generation: 1<<53 + 1, Reason: "ready",
		MaxJobs: 256, MemoryBytes: 1 << 40, StorageBytes: 1 << 50, TrafficBytesPerSecond: 1 << 40,
		HeldJobs: 2, HeldMemoryBytes: 3, HeldStorageBytes: 4, HeldTrafficBytesPerSecond: 5}
	codec := controlCodec{}
	encoded, err := codec.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	defer encoded.Free()
	wire := encoded.Materialize()
	got := new(v1.ProviderStatus)
	if err := DecodeControl(wire, got); err != nil || !proto.Equal(got, original) {
		t.Fatal("provider status round trip", err)
	}
	reject := func(raw []byte) {
		t.Helper()
		if err := DecodeControl(raw, got); err == nil || !proto.Equal(got, original) {
			t.Fatal("malformed status accepted or previous data modified")
		}
	}
	reject(append(bytes.Clone(wire), 96, 1)) // unknown
	reject(append(bytes.Clone(wire), 88, 5)) // duplicate
	reject(wire[:len(wire)-1])
	reject(make([]byte, 513))
	for _, change := range []func(*v1.ProviderStatus){
		func(s *v1.ProviderStatus) { s.Profile = "bad/profile" },
		func(s *v1.ProviderStatus) { s.Generation = 0 },
		func(s *v1.ProviderStatus) { s.Reason = "disabled" },
		func(s *v1.ProviderStatus) { s.Reason = "ok" },
		func(s *v1.ProviderStatus) { s.MaxJobs++ },
		func(s *v1.ProviderStatus) { s.MemoryBytes++ },
		func(s *v1.ProviderStatus) { s.StorageBytes++ },
		func(s *v1.ProviderStatus) { s.TrafficBytesPerSecond++ },
		func(s *v1.ProviderStatus) { s.HeldJobs = s.MaxJobs },
		func(s *v1.ProviderStatus) { s.HeldJobs = 0 },
		func(s *v1.ProviderStatus) { s.HeldMemoryBytes = s.MemoryBytes },
		func(s *v1.ProviderStatus) { s.HeldMemoryBytes = 1 },
		func(s *v1.ProviderStatus) { s.HeldStorageBytes = s.StorageBytes + 1 },
		func(s *v1.ProviderStatus) { s.HeldTrafficBytesPerSecond = s.TrafficBytesPerSecond + 1 },
	} {
		bad := proto.Clone(original).(*v1.ProviderStatus)
		change(bad)
		raw, err := proto.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		reject(raw)
	}
}
