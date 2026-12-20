package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errBrowser = errors.New("local browser reader unavailable")

func browsePublicCommand() *cobra.Command {
	var o controlOptions
	var torOffline bool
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
			return servePublicReader(cmd, dir, &pb.PublicReaderRequest{
				Uri: d.uri, Generation: generation, Public: true, Activation: d.activation[:], TorOffline: torOffline,
			})
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errArguments })
	o.bindDestination(cmd)
	cmd.Flags().BoolFunc("tor-offline", "Test a disposable onion origin on loopback with Tor networking disabled", func(value string) error {
		if value != "true" || torOffline {
			return errArguments
		}
		torOffline = true
		return nil
	})
	bindUniqueString(cmd, "profile", "Absolute path to the enrolled reader profile (required)", &o.dir)
	return cmd
}

// Keep the control stream open as long as the user wants the listener.
// The CLI never binds a socket or handles requests from the browser.
func servePublicReader(cmd *cobra.Command, dir string, q *pb.PublicReaderRequest) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute+10*time.Second)
	defer cancel()
	startup, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	client, err := api.Dial(startup, dir, "cli")
	if err != nil {
		return controlError(err)
	}
	defer client.Close()
	if q.Generation == 0 {
		snapshot, err := client.GetStatus(startup, &pb.StatusRequest{Header: client.Header("")})
		if err != nil {
			return controlError(err)
		}
		q.Generation = snapshot.Generation
	}
	q.Header = client.Header("")
	if rpc.CheckRequest(q) != nil {
		return errArguments
	}
	end, _ := startup.Deadline()
	limit := time.AfterFunc(time.Until(end), cancel)
	defer limit.Stop()
	stream, err := client.ServePublicReader(ctx, q)
	if err != nil {
		return controlError(err)
	}
	ready, err := stream.Recv()
	limit.Stop()
	stop()
	if err != nil {
		if status.Code(err) == codes.Unimplemented {
			return errors.New("the public reader needs a matching version of bunkerd")
		}
		return errBrowser
	}
	err = json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
		URL          string    `json:"url"`
		Expires      time.Time `json:"expires_at"`
		Generation   uint64    `json:"generation,string"`
		TorOffline   bool      `json:"tor_offline,omitempty"`
		LoopbackPort uint32    `json:"loopback_port,omitempty"`
	}{ready.Url, time.UnixMilli(ready.ExpiresMs).UTC(), ready.Generation, q.TorOffline, ready.LoopbackPort})
	if err != nil {
		return err
	}
	_, err = stream.Recv()
	if !errors.Is(err, io.EOF) && cmd.Context().Err() == nil {
		return errBrowser
	}
	return nil
}
