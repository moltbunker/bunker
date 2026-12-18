package discovery

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// ProfileMeeting returns the meeting point list a profile trusts. issuer is
// the independently pinned key in lowercase hex. The profile keeps the
// newest list it has verified. The offered file, which ships with the
// program, replaces it only when it is newer. An older file is a normal
// sight after a list update and is passed over. A file that does not verify
// is an error. The caller holds the profile.
func ProfileMeeting(dir, network, issuer, offered string) (Meeting, error) {
	return profileList(meetingKind, storage.KeptMeeting, storage.KeepMeeting, dir, network, issuer, offered)
}

// ProfileNodes is ProfileMeeting for the list of nodes that host clones for
// other computers.
func ProfileNodes(dir, network, issuer, offered string) (Meeting, error) {
	return profileList(nodesKind, storage.KeptNodes, storage.KeepNodes, dir, network, issuer, offered)
}

func profileList(k kind, read func(string) ([]byte, error), write func(string, []byte) error, dir, network, issuer, offered string) (Meeting, error) {
	key, err := hex.DecodeString(issuer)
	if err != nil || len(issuer) != 64 || hex.EncodeToString(key) != issuer || !records.ValidIssuer(key) {
		return Meeting{}, ErrMeeting
	}
	kept, err := read(dir)
	if err != nil {
		return Meeting{}, ErrMeeting
	}
	if offered == "" {
		return open(k, kept, network, key)
	}
	if !filepath.IsAbs(offered) || filepath.Clean(offered) != offered {
		return Meeting{}, ErrMeeting
	}
	f, err := os.Open(offered)
	if err != nil {
		return Meeting{}, ErrMeeting
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err := errors.Join(err, f.Close()); err != nil {
		return Meeting{}, ErrMeeting
	}
	keep, current, err := adopt(k, kept, raw, network, key)
	if errors.Is(err, ErrMeetingStale) {
		keep = kept
		current, err = open(k, kept, network, key)
	}
	if err != nil {
		return Meeting{}, ErrMeeting
	}
	if !bytes.Equal(keep, kept) {
		if err := write(dir, keep); err != nil {
			return Meeting{}, ErrMeeting
		}
	}
	return current, nil
}
