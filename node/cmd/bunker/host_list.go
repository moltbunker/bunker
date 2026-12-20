package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/records"
)

const hostListNetwork = "wasm"

func hostListCommand(p *product) *cobra.Command {
	root := &cobra.Command{Use: "host-list", GroupID: groupComputer, Args: noArgs,
		Short:   "Prepare and verify signed hosting lists offline",
		Long:    "Review WASM hosting nodes and assemble a signed list with a detached Ed25519 signature. These commands never start a node, adopt a list or contact any host.",
		Example: "bunker host-list verify nodes.cbor --issuer KEY\tCheck a signed list against the trusted issuer",
		RunE:    func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	for _, step := range []struct {
		use, short, example string
	}{
		{"prepare KEY=ADDRESS[,ADDRESS]...", "Write the message for an independent signer", "prepare --issuer KEY --generation 1 --out request.cbor HOST=/ip4/192.0.2.1/tcp/4100"},
		{"inspect REQUEST", "Review an unsigned signing request", "inspect request.cbor --issuer KEY"},
		{"seal REQUEST", "Verify a detached signature and write a signed list", "seal request.cbor --issuer KEY --signature signature.bin --out nodes.cbor"},
		{"verify LIST", "Verify a signed list against a trusted issuer", "verify nodes.cbor --issuer KEY"},
	} {
		var opts hostListOptions
		cmd := &cobra.Command{Use: step.use, Short: step.short, Args: cobra.ExactArgs(1),
			Example: "bunker host-list " + step.example + "\t" + step.short,
			RunE:    func(cmd *cobra.Command, args []string) error { return opts.run(cmd, p, args) }}
		bindUniqueString(cmd, "issuer", "Independently trusted issuer public key in lowercase hex", &opts.issuer)
		bindUniqueString(cmd, "after", "Require a newer generation than this signed list", &opts.after)
		switch cmd.Name() {
		case "prepare":
			cmd.Args = cobra.RangeArgs(1, 16)
			bindUniqueString(cmd, "generation", "Positive decimal generation", &opts.generation)
		case "seal":
			bindUniqueString(cmd, "signature", "File containing the raw 64-byte Ed25519 signature", &opts.signature)
		}
		if cmd.Name() == "prepare" || cmd.Name() == "seal" {
			bindUniqueString(cmd, "out", "New output file, created with mode 0600", &opts.out)
		}
		root.AddCommand(cmd)
	}
	return root
}

type hostListOptions struct {
	issuer, generation, after, signature, out string
}

func hostListRead(cmd *cobra.Command, path string, limit int) ([]byte, error) {
	if path == "" || path == "-" {
		return nil, errors.New("provide a regular file for each input")
	}
	return readInput(cmd, path, limit)
}

func (o hostListOptions) run(cmd *cobra.Command, p *product, args []string) error {
	var issuer [32]byte
	if !decodePin(o.issuer, &issuer) || !records.ValidIssuer(issuer[:]) {
		return errors.New("use --issuer with the trusted Ed25519 public key in lowercase hex")
	}
	m := discovery.Meeting{Network: hostListNetwork, Issuer: issuer}
	var data []byte
	var err error
	action := cmd.Name()
	if action == "prepare" {
		n, ok := decimalCounter(o.generation)
		if !ok || n == 0 {
			return errors.New("provide a positive decimal --generation")
		}
		m.Generation = n
		for _, arg := range args {
			key, addresses, ok := strings.Cut(arg, "=")
			var point discovery.Point
			if !ok || !decodePin(key, &point.Public) || len(addresses) > 2*64+1 {
				return errors.New("use KEY=ADDRESS[,ADDRESS] for each hosting node")
			}
			point.Addrs = strings.Split(addresses, ",")
			m.Points = append(m.Points, point)
		}
		data, err = m.NodesSigningInput()
		if err != nil {
			return errors.New("check that each host has a distinct peer key and unique IPv4 TCP or QUIC addresses")
		}
	} else {
		data, err = hostListRead(cmd, args[0], discovery.MaxHostListBytes)
		if err != nil {
			return err
		}
		if action == "verify" {
			m, err = discovery.OpenNodes(data, hostListNetwork, issuer[:])
		} else {
			m, err = discovery.InspectNodesRequest(data, hostListNetwork, issuer[:])
		}
		if err != nil {
			return errors.New("invalid host list or signature for the pinned WASM issuer")
		}
	}
	if o.after != "" {
		raw, err := hostListRead(cmd, o.after, discovery.MaxHostListBytes)
		if err != nil {
			return err
		}
		prior, err := discovery.OpenNodes(raw, hostListNetwork, issuer[:])
		if err != nil || m.Generation <= prior.Generation {
			return errors.New("use a valid signed list from this issuer with an earlier generation for --after")
		}
	}
	if action != "verify" {
		// newPlaceHost uses the next 512 TCP ports for clones. Existing
		// signatures are still verifiable against the full wire schema.
		for _, point := range m.Points {
			for _, addr := range point.Addrs {
				// NodesSigningInput has already checked the address grammar.
				port, err := strconv.Atoi(strings.Split(addr, "/")[4])
				if err != nil || port < 1024 || port > 65535-512 {
					return errors.New("choose host ports from 1024 through 65023 to leave room for clones")
				}
			}
		}
	}
	if action == "seal" {
		sig, err := hostListRead(cmd, o.signature, ed25519.SignatureSize)
		if err != nil {
			return errors.New("provide the raw detached Ed25519 signature file with --signature")
		}
		data, err = m.SealNodes(sig)
		if err != nil {
			return errors.New("the detached signature does not match the reviewed message and issuer")
		}
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	if action == "prepare" || action == "seal" {
		if o.out == "" || o.out == "-" {
			return errors.New("name a new file with --out")
		}
		f, err := os.OpenFile(o.out, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot create the output file. Choose a new name with --out")
		}
		_, err = f.Write(data)
		if errors.Join(err, f.Sync(), f.Close()) != nil {
			return errors.New("could not finish the output file. Discard it and retry with a new name")
		}
	}
	return showHostList(cmd, p, m, data, action == "verify" || action == "seal")
}

func showHostList(cmd *cobra.Command, p *product, m discovery.Meeting, data []byte, signed bool) error {
	hosts := make([]string, len(m.Points))
	for i, point := range m.Points {
		hosts[i] = buildHex(point.Public) + "=" + strings.Join(point.Addrs, ",")
	}
	digest := buildHex(sha256.Sum256(data))
	if p.json {
		return p.emit(cmd, struct {
			Verified   bool     `json:"signature_verified"`
			Network    string   `json:"network"`
			Issuer     string   `json:"issuer"`
			Generation string   `json:"generation"`
			SHA256     string   `json:"sha256"`
			Hosts      []string `json:"hosts"`
		}{signed, m.Network, buildHex(m.Issuer), strconv.FormatUint(m.Generation, 10), digest, hosts})
	}
	state := "Unsigned request"
	if signed {
		state = "Verified host list"
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "%s for %s, generation %d\nIssuer  %s\nSHA-256 %s\n", state, m.Network, m.Generation, buildHex(m.Issuer), digest)
	for _, host := range hosts {
		fmt.Fprintln(w, host)
	}
	if len(hosts) < 4 {
		fmt.Fprintln(w, "Remote placement requires at least four distinct hosting nodes.")
	}
	return nil
}
