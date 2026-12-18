package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"sort"
	"sync"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// Each profile holds one bounded export. Later pages require the same
// authenticated principal, boot, request and fresh snapshot token.
type diagnosticReport struct {
	mu         sync.Mutex
	snapshot   [32]byte
	caller, id string
	expires    time.Time
	pages      [][]byte
	left       uint32
}

func (c *control) GetReportPage(ctx context.Context, q *v1.ReportRequest) (*v1.ReportPage, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	if caller == "" || ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d := &c.report
	if !d.mu.TryLock() {
		return nil, unavailable
	}
	defer d.mu.Unlock()
	if q.Page == 0 {
		pages, left, err := collectReport(ctx, c.cfg.Dir)
		if err != nil {
			return nil, unavailable
		}
		d.pages, d.left = pages, left
		d.caller, d.id = caller, q.Header.RequestId
		d.expires = c.auth.now().Add(time.Minute)
		rand.Read(d.snapshot[:])
	} else if !c.auth.now().Before(d.expires) || caller != d.caller || q.Header.RequestId != d.id || !bytes.Equal(q.Snapshot, d.snapshot[:]) {
		return nil, denied
	}
	if int(q.Page) >= len(d.pages) {
		return nil, denied
	}
	out := &v1.ReportPage{RequestId: d.id, Profile: c.auth.profile, Generation: c.auth.generation, Page: q.Page, Snapshot: bytes.Clone(d.snapshot[:]),
		Records: d.pages[q.Page], LeftOut: d.left, More: int(q.Page)+1 < len(d.pages)}
	if !out.More {
		d.pages = nil
	}
	return out, nil
}

func checkReportPage(q *v1.ReportRequest, r *v1.ReportPage, generation uint64) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckReportPage(r) != nil || r.RequestId != q.Header.RequestId || r.Profile != q.Header.Profile || r.Generation != generation ||
		r.Page != q.Page || q.Page != 0 && !bytes.Equal(q.Snapshot, r.Snapshot) {
		return denied
	}
	return nil
}

type reportRecord struct {
	line []byte
	end  time.Time
}

func collectReport(ctx context.Context, root string) ([][]byte, uint32, error) {
	var kept []reportRecord
	var left uint32
	for _, folder := range reportFolders(root) {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		kept = append(kept, reportRecords(ctx, folder)...)
		sort.SliceStable(kept, func(i, j int) bool { return kept[i].end.Before(kept[j].end) })
		// Reserve space for the checks, JSON wrapper and metadata.
		size, first := 0, len(kept)
		for first > 0 && size+len(kept[first-1].line)+1 <= rpc.MaxReportBytes-(64<<10) {
			first--
			size += len(kept[first].line) + 1
		}
		left += uint32(first)
		clear(kept[:first])
		kept = kept[first:]
	}
	pages := [][]byte{nil}
	for _, record := range kept {
		at := len(pages) - 1
		if len(pages[at])+len(record.line)+1 > rpc.MaxReportPage {
			pages = append(pages, nil)
			at++
		}
		pages[at] = append(pages[at], record.line...)
		pages[at] = append(pages[at], '\n')
	}
	return pages, left, ctx.Err()
}
