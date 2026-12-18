package main

import (
	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/p2p"
)

// nodes returns the hosting nodes this profile trusts, or nothing for a
// daemon that deploys to none.
func (o peerOptions) nodes(dir string) ([]p2p.Contact, error) {
	if o.nodeIssuer == "" {
		return nil, nil
	}
	current, err := discovery.ProfileNodes(dir, o.network, o.nodeIssuer, o.nodeList)
	if err != nil {
		return nil, errTransport
	}
	return current.Contacts(), nil
}

// meeting returns the meeting point list this node trusts, or nil when none
// was asked for. A list that does not verify stops the start.
func (o peerOptions) meeting(dir string) (*discovery.Meeting, error) {
	if o.meetingIssuer == "" && o.meetingList == "" {
		return nil, nil
	}
	if o.reach != "network" {
		return nil, errTransport
	}
	current, err := discovery.ProfileMeeting(dir, o.network, o.meetingIssuer, o.meetingList)
	if err != nil {
		return nil, errTransport
	}
	return &current, nil
}
