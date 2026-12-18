//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"unicode/utf8"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func init() {
	var pin [32]byte
	if decodePin(macHarnessDaemon, &pin) {
		bootstrapNode = func(ctx context.Context, dir string) error {
			daemon, err := bundledTool("bunkerd")
			if err != nil {
				return err
			}
			_, err = startNode(ctx, dir, daemon, macHarnessDaemon)
			return err
		}
	}
}

// Honor the same --node selection for standalone WASM commands as for deploy.
func authoringControl(cmd *cobra.Command) agentControl {
	dir, _ := cmd.Root().PersistentFlags().GetString("node")
	return (&product{dir: dir}).control()
}

func (c agentControl) inspectBuild(ctx context.Context, dir string) (result *pb.BuildReview, err error) {
	var tooLarge int64
	if err = c.ensure(ctx); err != nil {
		return nil, err
	}
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var e error
		result, e = client.InspectBuild(ctx, &pb.InspectBuildRequest{Header: client.Header(""), Directory: dir})
		if status.Code(e) == codes.OutOfRange {
			tooLarge, _ = strconv.ParseInt(status.Convert(e).Message(), 10, 64)
		}
		return e
	})
	if tooLarge > 64<<20 {
		return nil, fmt.Errorf("that program is %d bytes. The limit is 64 MiB (%d bytes)", tooLarge, 64<<20)
	}
	return result, err
}

func (c agentControl) buildAgent(ctx context.Context, q *pb.BuildAgentRequest) (result *pb.BuildAgentReply, err error) {
	var reason string
	if err = c.ensure(ctx); err != nil {
		return nil, err
	}
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		q.Header = client.Header(q.GetHeader().GetRequestId())
		var e error
		result, e = client.BuildAgent(ctx, q)
		if e != nil {
			reason = status.Convert(e).Message()
		}
		return e
	})
	if err != nil {
		switch reason {
		case "wasm_create_capacity", "wasm_create_toolchain", "wasm_create_destination", "wasm_create_compile", "wasm_create_validation", "wasm_create_test", "wasm_create_mismatch", "wasm_create_timeout", "wasm_create_cancelled":
			return nil, errors.New(reason)
		}
	}
	return result, err
}

func (c agentControl) testBuild(ctx context.Context, q *pb.TestBuildRequest) (result *pb.TestBuildReply, err error) {
	if err = c.ensure(ctx); err != nil {
		return nil, err
	}
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		q.Header = client.Header("")
		var e error
		result, e = client.TestBuild(ctx, q)
		return e
	})
	return result, err
}

func (o wasmOptions) compile(cmd *cobra.Command, data, input []byte, expected, replyHash [32]byte) error {
	dir, err := filepath.Abs(o.out)
	if err != nil || o.out == "" {
		return errWasmCreateInput
	}
	if o.language == "" {
		o.language = "c"
	}
	out, err := authoringControl(cmd).buildAgent(cmd.Context(), &pb.BuildAgentRequest{
		Header: &pb.Header{RequestId: o.operationID}, Directory: dir, Language: o.language, Route: o.route, Source: data, SourceSha256: expected[:], Input: input, ExpectedSha256: replyHash[:], SaveSource: o.creating,
	})
	if err != nil {
		return err
	}
	receipt, err := wasmapp.ParseReceipt(out.Receipt)
	if err != nil {
		return errWasmReview
	}
	if o.creating {
		return writeBuildOutput(cmd, wasmCreateResult{Receipt: receipt, Reply: append([]byte{}, out.Reply...)})
	}
	return writeBuildOutput(cmd, receipt)
}

func (o wasmOptions) runComponent(cmd *cobra.Command, name string, input []byte, pin [32]byte) error {
	path, err := filepath.Abs(name)
	if err != nil {
		return err
	}
	dest := ""
	if o.out != "" {
		if dest, err = filepath.Abs(o.out); err != nil {
			return err
		}
	}
	out, err := authoringControl(cmd).testBuild(cmd.Context(), &pb.TestBuildRequest{
		Component: path, ComponentSha256: pin[:], Route: o.route, Input: input, ProposalDirectory: dest,
	})
	if err != nil {
		return err
	}
	reply := append([]byte{}, out.Reply...)
	if dest != "" {
		return writeBuildOutput(cmd, sourceProposal{Author: o.digest, Route: o.route, Input: buildHex(sha256.Sum256(input)), Source: buildHex(sha256.Sum256(reply))})
	}
	report := struct {
		Component string  `json:"component_sha256"`
		Reply     *string `json:"reply,omitempty"`
		Binary    []byte  `json:"reply_base64"`
	}{Component: o.digest, Binary: reply}
	if utf8.Valid(reply) {
		value := string(reply)
		report.Reply = &value
	}
	return writeBuildOutput(cmd, report)
}

func (c agentControl) buildProject(ctx context.Context, dir, operationID string) (result *pb.ProjectBuildReply, err error) {
	var reason string
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var e error
		result, e = client.BuildProject(ctx, &pb.BuildProjectRequest{Header: client.Header(operationID), Directory: dir})
		if e != nil {
			reason = status.Convert(e).Message()
		}
		return e
	})
	if err != nil {
		switch reason {
		case "wasm_create_mismatch":
			return nil, errors.New("the agent built, but its test reply differed from " + projectFile + ". Nothing was deployed")
		case "invalid project", "expected a project or a verified build":
			return nil, errors.New("cannot read " + projectFile + ". Compare it with one from: bunker new NAME")
		case "previous build incomplete or changed":
			return nil, errors.New("the previous build is incomplete or could not be verified")
		case "wasm_create_capacity":
			return nil, errors.New("the builder is busy or low on resources. Try again when it has capacity")
		case "wasm_create_compile":
			return nil, errors.New("the offline build did not finish. Check the source and build tools with: bunker doctor")
		case "wasm_create_validation", "wasm_create_test":
			return nil, errors.New("the built program failed validation or its test. Nothing was deployed")
		case "wasm_create_timeout", "wasm_create_cancelled":
			return nil, errors.New("the build stopped before completion. Nothing was deployed")
		case "wasm_create_destination":
			return nil, errors.New("could not save the build in the project folder")
		case "build kit unavailable", "wasm_create_toolchain":
			return nil, errors.New("this Mac has no build kit for that language. Check it with: bunker doctor")
		}
	}
	return result, err
}
