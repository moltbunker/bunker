package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// report is what bunker doctor --export writes for someone who helps to
// find a problem: the checks, and the records that the node and its clones
// kept of their own steps. A record holds fixed words, numbers and IDs. A
// stored line that holds anything else is left out, and so is every folder
// name, key and request.
type report struct {
	Made     string            `json:"made"`
	Version  string            `json:"version"`
	Platform string            `json:"platform"`
	OK       bool              `json:"ok"`
	Checks   []check           `json:"checks"`
	Records  []json.RawMessage `json:"records"`
	LeftOut  int               `json:"records_left_out"`
}

// reportPages reads one coherent snapshot through the authenticated
// connection. No file is written if the daemon stops between pages.
func (c agentControl) reportPages(ctx context.Context) ([]json.RawMessage, int, error) {
	var records []json.RawMessage
	left, total := 0, 0
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		q := &pb.ReportRequest{Header: client.Header("")}
		for q.Page < rpc.MaxReportPages {
			page, err := client.GetReportPage(ctx, q)
			if err != nil {
				return err
			}
			total += len(page.Records)
			if total > rpc.MaxReportBytes || q.Page != 0 && left != int(page.LeftOut) {
				return errOutput
			}
			left = int(page.LeftOut)
			for raw := page.Records; len(raw) > 0; {
				line, rest, _ := bytes.Cut(raw, []byte{'\n'})
				records = append(records, json.RawMessage(line))
				raw = rest
			}
			if !page.More {
				return nil
			}
			q.Snapshot = page.Snapshot
			q.Page++
		}
		return errOutput
	})
	if errors.Is(err, errNoAgents) {
		return nil, 0, errors.New("this node cannot export a report. Use matching versions of bunker and bunkerd")
	}
	return records, left, err
}

// export writes the report to a new private file. It never replaces one.
func (p *product) export(ctx context.Context, file string, healthy bool, checks []check) error {
	records, left, err := p.control().reportPages(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(report{Made: time.Now().UTC().Format(time.RFC3339), Version: buildinfo.Version,
		Platform: runtime.GOOS + "/" + runtime.GOARCH, OK: healthy, Checks: checks, Records: records, LeftOut: left})
	if err != nil || len(data)+1 > rpc.MaxReportBytes {
		return errOutput
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return errors.New("that file is already there. Name a new one")
	}
	if err != nil {
		return errors.New("cannot write that file")
	}
	_, err = f.Write(append(data, '\n'))
	if e := f.Close(); err != nil || e != nil {
		_ = os.Remove(file)
		return errors.New("cannot write that file")
	}
	return nil
}
