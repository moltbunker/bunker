package rpc

import (
	"bytes"

	"bunker.local/node/internal/observe"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

const (
	MaxReportBytes = 4 << 20
	MaxReportPage  = 400 << 10
	MaxReportPages = 12
)

func CheckReportRequest(q *v1.ReportRequest) error {
	if q == nil || !validControlProof(q.Header) ||
		q.Page >= MaxReportPages || q.Page == 0 && len(q.Snapshot) != 0 || q.Page != 0 && !validCommitment(q.Snapshot) {
		return ErrControl
	}
	return nil
}

func CheckReportPage(r *v1.ReportPage) error {
	if r == nil || r.Generation == 0 || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		r.Page >= MaxReportPages || !validCommitment(r.Snapshot) || len(r.Records) > MaxReportPage ||
		r.More && r.Page == MaxReportPages-1 || len(r.Records) == 0 && (r.More || r.Page > 0) || r.LeftOut > 1<<20 {
		return ErrControl
	}
	for data := r.Records; len(data) > 0; {
		line, rest, ok := bytes.Cut(data, []byte{'\n'})
		if !ok {
			return ErrControl
		}
		if _, ok := observe.ReportRecord(line); !ok {
			return ErrControl
		}
		data = rest
	}
	return nil
}
