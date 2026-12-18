package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/routing"
	"github.com/spf13/cobra"
)

var errRequester = errors.New("paper requester unavailable")

type requesterOptions struct {
	paperOptions
	deployment, selection, clockError string
	second, third, standby            []string
}

type requesterInput struct {
	paperInput
	deployment string
	digest     [32]byte
	contacts   []p2p.Contact
	skew       time.Duration
}

func (o *requesterOptions) flags(c *cobra.Command) {
	bind := paperFlags(c, "request-", errRequester)
	o.paperOptions.flags(bind)
	bind("clock-error-ms", &o.clockError, 8, "Independent clock error bound (1–7499 milliseconds), required with a standby")
	bind("deployment", &o.deployment, 36, "Pending deployment ID locked by the CLI")
	bind("selection", &o.selection, 64, "Exact SHA-256 from lock-placement in lowercase hex")
	target := func(name string, dst *[]string, usage string) {
		c.Flags().Func("request-"+name+"-at", usage, func(value string) error {
			if value == "" || len(value) > 64 || len(*dst) >= 2 {
				return errRequester
			}
			*dst = append(*dst, value)
			return nil
		})
	}
	target("second", &o.second, "Loopback address of the first --invite (slot 2, repeat per listener)")
	target("third", &o.third, "Loopback address of the second --invite (slot 3, repeat per listener)")
	target("standby", &o.standby, "Loopback address of the third --invite (reserved replacement in slot 1, repeat per listener)")
}

func (o requesterOptions) load(ctx context.Context, cfg p2p.Config) (*requesterInput, error) {
	if o.paperOptions == (paperOptions{}) && o.deployment == "" && o.selection == "" && o.clockError == "" && len(o.second)+len(o.third)+len(o.standby) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	listeners := [][]string{cfg.Listen, o.second, o.third}
	if len(o.standby) != 0 {
		listeners = append(listeners, o.standby)
	}
	in := &requesterInput{deployment: o.deployment, contacts: make([]p2p.Contact, len(listeners))}
	if len(in.contacts) == 4 {
		ms := stageNumber(o.clockError)
		// Initial proofs live at most 15 seconds. The issue time and
		// proof deadline each need an independent margin.
		if ms == 0 || ms >= 7500 {
			return nil, errRequester
		}
		in.skew = time.Duration(ms) * time.Millisecond
	} else if o.clockError != "" {
		return nil, errRequester
	}
	_, listenErr := loopback.Parse(cfg.Listen, false)
	if !cfg.Enabled || cfg.Network != "research" || cfg.OutboundOnly || cfg.ProbeRelay || listenErr != nil || len(cfg.Invited) != len(listeners)-1 || len(o.deployment) != 36 || !strings.HasPrefix(o.deployment, "dep-") ||
		strings.Trim(o.deployment[4:], "0123456789abcdef") != "" || !readerDigest(o.selection, &in.digest) {
		return nil, errRequester
	}

	seen := make(map[string]bool)
	for i, addrs := range listeners {
		for _, addr := range addrs {
			if seen[addr] {
				return nil, errRequester
			}
			seen[addr] = true
		}
		in.contacts[i].Addrs = slices.Clone(addrs)
		if i > 0 {
			for _, other := range cfg.Invited[:i-1] {
				if bytes.Equal(other, cfg.Invited[i-1]) {
					return nil, errRequester
				}
			}
			in.contacts[i].PublicKey = bytes.Clone(cfg.Invited[i-1])
			if p2p.ValidateContact(in.contacts[i]) != nil {
				return nil, errRequester
			}
		}
	}
	verified, err := o.paperOptions.verify(ctx, cfg)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errRequester
	}
	in.paperInput = *verified
	return in, nil
}

// Verify every destination before any offer. After the transport starts
// repeat this with the bound local listeners before installing the RPC.
func (in *requesterInput) matches(local p2p.Contact, members []routing.SelectionMember) bool {
	if len(members) != len(in.contacts) || len(members) != 3 && len(members) != 4 {
		return false
	}
	for i, m := range members {
		c := in.contacts[i]
		if i == 0 {
			c = local
		}
		ep, err := p2p.ReadinessEndpoint(m.Slot.Network, c)
		if err != nil || ep != m.Endpoint || !bytes.Equal(c.PublicKey, m.Slot.Provider[:]) {
			return false
		}
	}
	return true
}
