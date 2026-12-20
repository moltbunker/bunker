package rpc

import (
	"bytes"
	"regexp"
	"strconv"

	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/tor"
)

func CheckPublicReaderRequest(q *v1.PublicReaderRequest) error {
	if q == nil || !validSnapshotHeader(q.Header, q.Generation) || !q.Public || !validCommitment(q.Activation) {
		return ErrControl
	}
	_, object, err := routing.ParsePinned(q.Uri)
	if err != nil || bytes.Equal(object[:], q.Activation) {
		return ErrControl
	}
	return nil
}

// The browser origin and fragment are chosen by the local daemon. Never
// let an arbitrary hostname or a credential in the query string escape.
var browserAddress = regexp.MustCompile("^http://[a-z2-7]{26}[.]localhost:([1-9][0-9]{0,4})/#[a-zA-Z0-9_-]{32}$")
var offlineAddress = regexp.MustCompile("^http://([a-z2-7]{56}[.]onion)/#[a-zA-Z0-9_-]{32}$")

func CheckPublicReaderReady(r *v1.PublicReaderReady) error {
	if r == nil || r.Generation == 0 || r.ExpiresMs <= 0 || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) {
		return ErrControl
	}
	if r.LoopbackPort != 0 {
		matched := offlineAddress.FindStringSubmatch(r.Url)
		if r.LoopbackPort < 1024 || r.LoopbackPort > 65535 || matched == nil || !tor.ValidHost(matched[1]) {
			return ErrControl
		}
		return nil
	}
	matched := browserAddress.FindStringSubmatch(r.Url)
	if matched == nil {
		return ErrControl
	}
	port, err := strconv.ParseUint(matched[1], 10, 16)
	if err != nil || port < 1024 {
		return ErrControl
	}
	return nil
}
