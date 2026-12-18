// Command meetingfixture signs a meeting point list with a key it makes up
// and forgets. It is for tests. A list that nodes ship with is signed by its
// real issuer, somewhere else.
//
//	meetingfixture -out FILE -network NAME [-generation N] [-nodes] KEY=ADDRESS[,ADDRESS]...
//
// With -nodes it signs a list of hosting nodes instead.
//
// It prints the throwaway issuer's public key.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/records"
)

func run() error {
	out := flag.String("out", "", "file to write the signed list to")
	network := flag.String("network", "", "network the list is for")
	generation := flag.Uint64("generation", 1, "generation of the list")
	nodes := flag.Bool("nodes", false, "sign a list of hosting nodes")
	flag.Parse()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	list := discovery.Meeting{Network: *network, Issuer: [32]byte(public), Generation: *generation}
	for _, arg := range flag.Args() {
		pin, addrs, ok := strings.Cut(arg, "=")
		raw, err := hex.DecodeString(pin)
		if !ok || err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("point %q is not KEY=ADDRESS[,ADDRESS]", arg)
		}
		list.Points = append(list.Points, discovery.Point{Public: [32]byte(raw), Addrs: strings.Split(addrs, ",")})
	}
	body, err := list.Payload()
	if *nodes {
		body, err = list.NodesPayload()
	}
	if err != nil {
		return err
	}
	signed, err := records.Seal(key, body)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, signed, 0o644); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(public))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "meetingfixture:", err)
		os.Exit(1)
	}
}
