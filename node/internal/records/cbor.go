// Package records encodes deterministic control records. Callers must normalize
// inputs and authorize the signing operation before invoking this package.
package records

import (
	"bytes"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

const MaxRecordBytes = 512 << 10

var (
	ErrEncoding = errors.New("invalid or noncanonical control record")
	encode      = func() cbor.EncMode {
		options := cbor.CoreDetEncOptions()
		options.TagsMd = cbor.TagsForbidden
		mode, err := options.EncMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
	decode = func() cbor.DecMode {
		mode, err := (cbor.DecOptions{
			DupMapKey:         cbor.DupMapKeyEnforcedAPF,
			IndefLength:       cbor.IndefLengthForbidden,
			TagsMd:            cbor.TagsForbidden,
			MaxNestedLevels:   16,
			MaxArrayElements:  4096,
			MaxMapPairs:       1024,
			ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		}).DecMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
)

// Canonical serializes a normalized, bounded Go value. Validate the actual
// emitted bytes, including values supplied by custom marshalers. No floats,
// non-integer map keys, tags, duplicate keys or non-minimal encodings survive.
func Canonical(value any) ([]byte, error) {
	raw, err := encode.Marshal(value)
	if err != nil {
		return nil, ErrEncoding
	}
	var data any
	if !exact(raw, &data) || !allowed(data) {
		return nil, ErrEncoding
	}
	return raw, nil
}

func allowed(value any) bool {
	switch v := value.(type) {
	case nil, bool, string, []byte, int64, uint64:
		return true
	case []any:
		for _, item := range v {
			if !allowed(item) {
				return false
			}
		}
		return true
	case map[any]any:
		for k, item := range v {
			switch k.(type) {
			case int64, uint64:
			default:
				return false
			}
			if !allowed(item) {
				return false
			}
		}
		return true
	}
	return false
}

// DecodeUnsigned accepts a canonical record in the selected closed schema.
// It verifies no issuer and grants no authority. Callers must bound the
// input for their specific protocol and check the domain and version.
func DecodeUnsigned[T any](raw []byte) (T, error) {
	var zero, decoded T
	if !exact(raw, &decoded) {
		return zero, ErrEncoding
	}
	encoded, err := Canonical(decoded)
	if err != nil || !bytes.Equal(encoded, raw) {
		return zero, ErrEncoding
	}
	return decoded, nil
}

// Decode into a fresh target and require its byte-for-byte reconstruction.
// This also rejects absent required fields, ambiguous nulls and trailing data.
func exact(raw []byte, dst any) bool {
	if len(raw) == 0 || len(raw) > MaxRecordBytes || decode.Unmarshal(raw, dst) != nil {
		return false
	}
	check, err := encode.Marshal(dst)
	return err == nil && bytes.Equal(raw, check)
}
