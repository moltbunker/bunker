//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"bunker.local/node/internal/authoring"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/projects"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const projectFile = projects.ManifestFile

type project = projects.Manifest

var wasmReviewRoute = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
var errProject = errors.New("invalid project manifest")

func projectBytes(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errProject
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 64<<10 {
		return nil, errProject
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errProject
	}
	return raw, nil
}

func readProject(folder string) (project, error) {
	data, err := projectBytes(filepath.Join(folder, projectFile))
	if err != nil {
		return project{}, err
	}
	return parseProject(data)
}

// parseProject checks a project file before anything is built from it.
func parseProject(raw []byte) (project, error) {
	var pr project
	bad := errProject
	in := json.NewDecoder(bytes.NewReader(raw))
	in.DisallowUnknownFields()
	if in.Decode(&pr) != nil || in.Decode(new(any)) != io.EOF {
		return pr, bad
	}
	if rpc.ProjectSource(pr.Language) == "" || (pr.Name != "" && !rpc.ValidAgentName(pr.Name)) {
		return pr, bad
	}
	if pr.Source == "" || pr.Source != filepath.Base(pr.Source) || strings.HasPrefix(pr.Source, ".") || strings.ContainsAny(pr.Source, "\x00\r\n") ||
		!wasmReviewRoute.MatchString(pr.Test.Route) || len(pr.Test.Input) > 1024 || len(pr.Test.Reply) > 64<<10 {
		return pr, bad
	}
	return pr, nil
}

func (b *macBuilder) acceptProject(raw []byte) (string, error) {
	pr, err := parseProject(raw)
	if err == nil && !b.kit.Available(pr.Language) {
		return "", errProject
	}
	return pr.Source, err
}

func (b *macBuilder) Project(ctx context.Context, folder string) (*pb.ProjectBuildReply, error) {
	if _, err := os.Lstat(filepath.Join(folder, projectFile)); errors.Is(err, os.ErrNotExist) {
		// A prebuilt folder is still independently inspected before preparation.
		if _, _, err := b.kit.Inspect(ctx, folder); err != nil {
			return nil, status.Error(codes.InvalidArgument, "expected a project or a verified build")
		}
		return &pb.ProjectBuildReply{Directory: folder}, nil
	}
	return b.buildProject(ctx, folder)
}

func (b *macBuilder) buildProject(ctx context.Context, folder string) (*pb.ProjectBuildReply, error) {
	pr, err := readProject(folder)
	bad := status.Error(codes.InvalidArgument, "invalid project")
	if err != nil {
		return nil, bad
	}
	if !b.kit.Available(pr.Language) {
		return nil, status.Error(codes.Unavailable, "build kit unavailable")
	}
	source := filepath.Join(folder, pr.Source)
	raw, err := projectBytes(source)
	if err != nil {
		return nil, bad
	}
	pin := sha256.Sum256(raw)
	data, err := vmimage.ReadPinned(ctx, source, pin, 64<<10)
	if err != nil {
		return nil, bad
	}
	reply := sha256.Sum256([]byte(pr.Test.Reply))
	key := sha256.Sum256([]byte(strings.Join([]string{pr.Language, hex.EncodeToString(pin[:]), pr.Test.Route, pr.Test.Input, hex.EncodeToString(reply[:])}, "\x00")))
	work := filepath.Join(folder, ".bunker")
	if err = os.Mkdir(work, 0700); err != nil && !os.IsExist(err) || !darwinacl.RuntimeDir(work) {
		return nil, bad
	}
	dir := filepath.Join(work, "build-"+hex.EncodeToString(key[:6]))
	result := &pb.ProjectBuildReply{Directory: dir, Name: pr.Name, Input: pr.Test.Input}
	if rpc.CheckProjectBuildReply(result) != nil {
		return nil, bad
	}
	if _, err = os.Lstat(dir); err == nil {
		// Only an exact, complete result is reusable after a timeout or restart.
		record, _, err := b.kit.Inspect(ctx, dir)
		receipt, parseErr := b.kit.ParseReceipt(record)
		input := sha256.Sum256([]byte(pr.Test.Input))
		if err != nil || parseErr != nil || receipt.Source != hex.EncodeToString(pin[:]) ||
			receipt.Route != pr.Test.Route || receipt.Input != hex.EncodeToString(input[:]) ||
			receipt.Expected != hex.EncodeToString(reply[:]) || authoring.Language(receipt.Profile) != pr.Language {
			return nil, status.Error(codes.FailedPrecondition, "previous build incomplete or changed")
		}
		return result, nil
	}
	_, err = b.Build(ctx, &pb.BuildAgentRequest{Header: &pb.Header{}, Directory: dir, Language: pr.Language, Route: pr.Test.Route,
		Source: data, SourceSha256: pin[:], Input: []byte(pr.Test.Input), ExpectedSha256: reply[:]})
	if err != nil {
		return nil, err
	}
	return result, nil
}
