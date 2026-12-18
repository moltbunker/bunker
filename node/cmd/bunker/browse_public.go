package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/gateway"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errBrowser = errors.New("local browser reader unavailable")

func browsePublicCommand() *cobra.Command {
	var o controlOptions
	cmd := &cobra.Command{
		Use:   "browse-public URI",
		Short: "Open a temporary local browser link to a pinned public reader",
		Long:  "Print a private, short-lived link for one public paper index. Keep this process running. Providers see public queries. Stop with Ctrl+C. Never share or log the link.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return errArguments
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if !o.public {
				return errors.New("browse-public requires --public because providers can read the input")
			}
			d, err := o.publicDestination(args[0])
			if err != nil {
				return err
			}
			dir := strings.TrimRight(o.dir, "/")
			if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || strings.IndexByte(dir, 0) >= 0 {
				return errArguments
			}
			var generation uint64
			if cmd.Flags().Changed("generation") {
				var ok bool
				generation, ok = decimalCounter(o.generation)
				if !ok || generation == 0 {
					return errArguments
				}
			}
			startup, stop := context.WithTimeout(cmd.Context(), 5*time.Second)
			defer stop()
			client, err := api.Dial(startup, dir, "cli")
			if err != nil {
				return controlError(err)
			}
			defer client.Close()
			generation, until, err := d.browserWindow(startup, client, generation)
			if err != nil {
				return err
			}
			stop()
			ctx, cancel := context.WithDeadline(cmd.Context(), until)
			defer cancel()
			query := func(ctx context.Context, route, input string) (string, error) {
				return d.browse(ctx, client, generation, route, input)
			}
			err = gateway.Serve(ctx, query, func(url string) error {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					URL        string    `json:"url"`
					Expires    time.Time `json:"expires_at"`
					Generation uint64    `json:"generation,string"`
				}{url, until.UTC(), generation})
			})
			if err != nil {
				return errBrowser
			}
			return nil
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errArguments })
	o.bindDestination(cmd)
	bindUniqueString(cmd, "profile", "Absolute path to the enrolled reader profile (required)", &o.dir)
	return cmd
}

// Refuse a stale boot, unavailable reader or mismatched pins before binding.
// The daemon checks the actual route, release and clock again for every read.
func (d publicDestination) browserWindow(ctx context.Context, client *api.Client, generation uint64) (uint64, time.Time, error) {
	if generation == 0 {
		header := client.Header("")
		snapshot, err := client.GetStatus(ctx, &pb.StatusRequest{Header: header})
		if err != nil {
			return 0, time.Time{}, controlError(err)
		}
		if snapshot.GetMajor() != rpc.Major || snapshot.Profile != header.Profile || snapshot.Generation == 0 {
			return 0, time.Time{}, errReply
		}
		generation = snapshot.Generation
	}
	req := &pb.AvailabilityRequest{Header: client.Header(""), Generation: generation}
	a, err := client.GetAvailability(ctx, req)
	if err != nil {
		return 0, time.Time{}, controlError(err)
	}
	if rpc.CheckAvailability(req, a) != nil || a.Reader == nil || a.Window != pb.Availability_WINDOW_ELIGIBLE ||
		!bytes.Equal(a.ReleaseSha256, d.release[:]) || !bytes.Equal(a.ActivationSha256, d.activation[:]) {
		return 0, time.Time{}, errBrowser
	}
	now := time.Now()
	remaining := time.Until(time.UnixMilli(a.CutoffMs))
	if remaining <= 0 {
		return 0, time.Time{}, errBrowser
	}
	return generation, now.Add(min(15*time.Minute, remaining)), nil
}

// Only this operation is reachable from the loopback adapter. All request
// identities and the destination are chosen on the CLI side of the boundary.
func (d publicDestination) browse(ctx context.Context, client *api.Client, generation uint64, route, input string) (string, error) {
	var kind pb.InvokeRequest_Route
	switch route {
	case "search":
		kind = pb.InvokeRequest_ROUTE_SEARCH
	case "document":
		kind = pb.InvokeRequest_ROUTE_DOCUMENT
	default:
		return "", errArguments
	}
	header := client.Header("")
	reply, err := client.QueryPublic(ctx, d.request(header, generation, kind, input))
	if err != nil {
		switch status.Code(err) {
		case codes.NotFound:
			return "", paper.ErrMissing
		case codes.ResourceExhausted:
			return "", paper.ErrBusy
		}
		return "", controlError(err)
	}
	if err := d.check(header.RequestId, generation, route, reply); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return string(reply.Reply), nil
}
