//go:build linux || (darwin && cgo)

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/sitebuild"
	"github.com/spf13/cobra"
	"golang.org/x/net/netutil"
)

var deploySite func(*product) *cobra.Command
var errSitePackage = errors.New("choose the unchanged build created by bunker site pack and check the recorded hashes")

func init() { websiteProduct = siteCommand }

func siteCommand(p *product) *cobra.Command {
	root := &cobra.Command{Use: "site", GroupID: groupAgents, Short: "Pack, preview and serve a static website",
		Long: "Use a built folder with index.html and public assets only. Preview the package before signing. After activation, serve reads from the clones on a loopback address.",
		Example: "bunker site pack ./dist --out ./atlas\tPackage the finished folder\n" +
			"bunker site preview ./atlas\tCheck it locally before signing\n" +
			"bunker site serve atlas\tOpen the deployed version locally"}
	var out string
	pack := &cobra.Command{Use: "pack FOLDER --out PACKAGE", Short: "Build one portable website from public files", Args: cobra.ExactArgs(1),
		Long:    "Check local HTML links and seal the file hashes in a reproducible package. Include only public files, up to 1,024 files and 63 MiB total. Signing happens at deployment.",
		Example: "bunker site pack ./dist --out ./atlas\tSave the site in a new folder",
		RunE: func(cmd *cobra.Command, args []string) error {
			source, err := filepath.Abs(args[0])
			if err != nil || args[0] == "" {
				return site.ErrFolder
			}
			dir, err := filepath.Abs(out)
			if err != nil || out == "" || source == dir || strings.HasPrefix(dir, source+string(filepath.Separator)) {
				return sitebuild.ErrOutput
			}
			built, err := sitebuild.Pack(cmd.Context(), source)
			if err != nil {
				return err
			}
			if err = built.Save(cmd.Context(), dir); err != nil {
				return err
			}
			m := built.Manifest
			component, record, manifest := built.Receipt.Component, buildHex(sha256.Sum256(built.Record())), built.Receipt.Source
			if p.json {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"pages": m.Pages(), "files": len(m.Files), "bytes": m.Size(), "component": component, "receipt": record, "manifest": manifest})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Packed %d pages · %d files · %d bytes\nComponent SHA-256 %s\nReceipt SHA-256 %s\nManifest SHA-256 %s\nPreview the new folder with bunker site preview PACKAGE.\n", m.Pages(), len(m.Files), m.Size(), component, record, manifest)
			return err
		}}
	bindUniqueString(pack, "out", "New package directory outside the website", &out)
	root.AddCommand(pack, siteServerCommand(p, false))
	if deploySite != nil {
		deploy := deploySite(p)
		deploy.Use = "deploy PACKAGE"
		deploy.Short = "Review and sign a website for three clones"
		deploy.Long = "Use the output of bunker site pack. The signed release binds the site manifest, the program and every asset. Activation requires a separate approval."
		deploy.Example = "bunker site deploy ./atlas --name atlas --minutes 30\tReview and launch a half-hour site"
		deploy.GroupID = ""
		root.AddCommand(deploy)
	}
	root.AddCommand(siteServerCommand(p, true), siteAddressCommand(p))
	return root
}

func siteAddressCommand(p *product) *cobra.Command {
	return &cobra.Command{Use: "address AGENT", Args: cobra.ExactArgs(1), Short: "Show the assigned name and release",
		Long:    "The address identifies this site for its lifetime. This command makes no DNS or browser request.",
		Example: "bunker site address atlas\tCheck the assigned name",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, a, err := p.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if a.SiteUrl == "" {
				return errors.New("choose a website agent")
			}
			if p.json {
				return p.emit(cmd, map[string]string{"url": a.SiteUrl, "release": hex.EncodeToString(a.Release)})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\nPublic access unverified\nRelease %x\n", a.SiteUrl, a.Release)
			return err
		}}
}

func siteServerCommand(p *product, live bool) *cobra.Command {
	var pin string
	var watch bool
	cmd := &cobra.Command{Use: "preview PACKAGE", Short: "Open a checked local build on a loopback port", Args: cobra.ExactArgs(1),
		Long:    "Verify the packaged files and print a local browser address. No daemon or signature is needed. Press Ctrl-C to stop.",
		Example: "bunker site preview ./atlas\tRead the packaged files locally"}
	if live {
		cmd.Use = "serve AGENT"
		cmd.Short = "Read a deployed site from its clones over the local node"
		cmd.Long = "Verify the site manifest against the active release. Serve checked files on this computer until you press Ctrl-C."
		cmd.Example = "bunker site serve atlas\tPrint a local URL for the active site"
		bindUniqueString(cmd, "release", "Expected SHA-256 of the live release", &pin)
	} else {
		bindUniqueString(cmd, "sha256", "Expected SHA-256 of agent.wasm", &pin)
	}
	cmd.Flags().BoolVar(&watch, "watch-stdin", false, "Stop when the parent closes standard input")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		if watch {
			in := cmd.InOrStdin()
			go func() { _, _ = io.Copy(io.Discard, in); cancel() }()
		}
		if live {
			start, stop := context.WithTimeout(ctx, 25*time.Second)
			m, handler, err := liveSite(start, p, args[0], pin)
			stop()
			if err != nil {
				return err
			}
			return serveSite(ctx, cmd.OutOrStdout(), p.json, m, handler)
		}
		dir, err := filepath.Abs(args[0])
		if err != nil || args[0] == "" {
			return errSitePackage
		}
		pack, err := sitebuild.Open(ctx, dir, pin)
		if err != nil {
			return errSitePackage
		}
		handler, err := site.Handler(pack.Manifest, pack.Fetch)
		if err != nil {
			return err
		}
		return serveSite(ctx, cmd.OutOrStdout(), p.json, pack.Manifest, handler)
	}
	return cmd
}

// Resolve once. Never follow a different agent, release or activation while
// a browser still has the old page open, even if a name is reused.
func liveSite(ctx context.Context, p *product, name, pin string) (site.Manifest, http.Handler, error) {
	c, a, err := p.find(ctx, name)
	if err != nil {
		return site.Manifest{}, nil, err
	}
	if pin != "" && hex.EncodeToString(a.Release) != pin || len(a.Activation) != 32 || len(a.Routes) != 1 || a.Routes[0] != sitebuild.Route {
		return site.Manifest{}, nil, errors.New("choose an active website with its matching release")
	}
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "existing", Agent: a.Id, Release: a.Release, IncludePayload: true})
	if err != nil {
		return site.Manifest{}, nil, err
	}
	r, err := originalRelease(a, terms, time.Now())
	if err != nil || !bytes.Equal(r.Probe, []byte(sitebuild.Probe)) {
		return site.Manifest{}, nil, errAgentState
	}
	ask := func(ctx context.Context, in []byte) ([]byte, error) {
		ctx, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		ans, e := c.query(ctx, a.Id, a.Release, sitebuild.Route, in)
		// The ordinary read retries can all fall in one traffic window
		// during a burst of image chunks. Wait for a full window to roll
		// over before one final bounded read. Never retry a changed reply.
		if errors.Is(e, errAgentBusy) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(1050 * time.Millisecond):
			}
			ans, e = c.query(ctx, a.Id, a.Release, sitebuild.Route, in)
		}
		if e != nil {
			return nil, e
		}
		if !bytes.Equal(ans.GetActivation(), a.Activation) || ans.Slot < 1 || ans.Slot > 3 || time.Now().Unix() >= r.Expires {
			return nil, errAgentState
		}
		i := ans.Slot - 1
		if !bytes.Equal(ans.Provider, r.Providers[i][:]) {
			spare, ok := r.SpareFor(uint64(ans.Slot))
			if !ok || !bytes.Equal(ans.Provider, spare.Key[:]) {
				return nil, errAgentState
			}
		}
		return ans.Reply, nil
	}
	raw, err := ask(ctx, r.Probe)
	if err != nil {
		return site.Manifest{}, nil, err
	}
	if sha256.Sum256(raw) != r.Expected {
		return site.Manifest{}, nil, site.ErrIntegrity
	}
	m, err := site.Parse(raw)
	if err != nil {
		return site.Manifest{}, nil, err
	}
	handler, err := site.Handler(m, func(ctx context.Context, offset int64, length int) ([]byte, error) {
		request, err := sitebuild.Request(offset, length)
		if err != nil {
			return nil, err
		}
		return ask(ctx, request)
	})
	if err != nil {
		return site.Manifest{}, nil, err
	}
	// HEAD, empty files and conditional requests can be answered from
	// metadata alone. They must still stop when the deployment stops.
	return m, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		check, cancel := context.WithTimeout(req.Context(), 5*time.Second)
		now, err := c.get(check, r.Agent)
		cancel()
		if err != nil || !isAlive(now) || time.Now().Unix() >= r.Expires ||
			!bytes.Equal(now.Release, a.Release) || !bytes.Equal(now.Activation, a.Activation) {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, req)
	}), nil
}

func serveSite(ctx context.Context, out io.Writer, asJSON bool, m site.Manifest, handler http.Handler) error {
	var cfg net.ListenConfig
	ln, err := cfg.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("could not start a local website listener")
	}
	defer ln.Close()
	host := ln.Addr().String()
	url := "http://" + host + "/"
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host {
				w.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	}
	if asJSON {
		err = json.NewEncoder(out).Encode(map[string]string{"url": url, "manifest": buildHex(sha256.Sum256(m.Bytes()))})
	} else {
		_, err = fmt.Fprintf(out, "Open %s on this computer. Press Ctrl-C to stop.\n", url)
	}
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err = srv.Serve(netutil.LimitListener(ln, 32))
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
