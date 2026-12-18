package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
)

var errPublicConsent = errors.New("query-public requires --public because providers can read the input")

func (o *controlOptions) bindPublic(cmd *cobra.Command) {
	cmd.Long = "Send a search or document query to bunker://<agent-hex>/paper-index@<release-hex>. " +
		"Supply the trusted activation digest separately. Providers can read the input. " +
		"Use public data only. Command arguments may appear in shell history and local process listings."
	o.bindDestination(cmd)
	bindUniqueString(cmd, "id", "Unique request ID for this daemon generation (required)", &o.id)
}

func (o *controlOptions) bindDestination(cmd *cobra.Command) {
	cmd.Flags().BoolFunc("public", "Consent to sharing the input with providers (required)", func(value string) error {
		if value != "true" || o.public {
			return errArguments
		}
		o.public = true
		return nil
	})
	bindUniqueString(cmd, "activation", "Trusted activation SHA-256 in lowercase `hex` (required)", &o.activation)
	bindUniqueString(cmd, "generation", "Expected daemon generation (defaults to current status)", &o.generation)
}

type publicDestination struct {
	uri                 string
	release, activation [32]byte
}

func (o *controlOptions) publicDestination(uri string) (publicDestination, error) {
	if !o.public {
		return publicDestination{}, errPublicConsent
	}
	_, digest, err := routing.ParsePinned(uri)
	var activation [32]byte
	if err != nil || !decodePin(o.activation, &activation) || activation == digest {
		return publicDestination{}, errArguments
	}
	return publicDestination{uri: uri, release: digest, activation: activation}, nil
}

func (d publicDestination) request(header *pb.Header, generation uint64, route pb.InvokeRequest_Route, input string) *pb.QueryPublicRequest {
	return &pb.QueryPublicRequest{
		Header: header, Generation: generation, Uri: d.uri, Route: route, Payload: []byte(input), ActivationSha256: d.activation[:],
	}
}

func (d publicDestination) check(id string, generation uint64, route string, reply *pb.QueryPublicResponse) error {
	if reply == nil || !requestID.MatchString(id) || reply.RequestId != id || generation == 0 || reply.Generation != generation ||
		d.release == [32]byte{} || d.activation == [32]byte{} || !bytes.Equal(reply.ReleaseSha256, d.release[:]) ||
		!bytes.Equal(reply.ActivationSha256, d.activation[:]) || rpc.CheckKnown(reply) != nil || !paper.ValidReply(route, reply.Reply) {
		return errReply
	}
	return nil
}

func (d publicDestination) write(out *json.Encoder, id string, generation uint64, route string, reply *pb.QueryPublicResponse) error {
	if err := d.check(id, generation, route, reply); err != nil {
		return err
	}
	return emit(out, struct {
		ID         string `json:"request_id"`
		Generation uint64 `json:"generation,string"`
		Release    string `json:"release_sha256"`
		Activation string `json:"activation_sha256"`
		Reply      string `json:"reply"`
	}{id, generation, hex.EncodeToString(d.release[:]), hex.EncodeToString(d.activation[:]), string(reply.Reply)})
}
