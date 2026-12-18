//go:build darwin

package main

import (
	"context"
	"errors"
	"strings"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// isLink says whether a deploy argument is a web address and not a folder.
func isLink(arg string) bool {
	return strings.Contains(arg, "://") || strings.HasPrefix(arg, "github.com/")
}

func (c agentControl) buildGitHub(ctx context.Context, arg string, follow bool, operationID string) (*pb.GitHubProjectReply, error) {
	link, err := rpc.ParseGitHubLink(arg)
	if err != nil {
		return nil, err
	}
	if follow && rpc.GitHubCommit(link.Ref) {
		return nil, errors.New("that link names one commit, which never changes. Use --follow with a link to the repository, a branch or a tag")
	}
	var reply *pb.GitHubProjectReply
	var code codes.Code
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var e error
		reply, e = client.BuildGitHub(ctx, &pb.BuildGitHubRequest{Header: client.Header(operationID), Link: arg, Follow: follow})
		code = status.Code(e)
		return e
	})
	switch code {
	case codes.Unimplemented:
		return nil, errors.New("this node cannot build a repository. Start a matching version of bunkerd with --agents and the Mac build kit")
	case codes.InvalidArgument:
		return nil, errors.New("the node could not fetch that project. Check the public GitHub link and bunker.json")
	case codes.FailedPrecondition:
		return nil, errors.New("the node could not build and test that project")
	case codes.Unavailable:
		return nil, errors.New("the node could not reach GitHub or its build kit. Try again later")
	case codes.ResourceExhausted:
		return nil, errors.New("the node is checking another project. Try again in a moment")
	}
	return reply, err
}
