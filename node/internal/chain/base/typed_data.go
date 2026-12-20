package base

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// TypedData reconstructs an external wallet's eth_signTypedData_v4 documents
// only from a local prepare reply. Both digests must match before either
// document is released. Chain reads and bytecode checks remain in the daemon.
func TypedData(decision, cost, digest, permitDigest string) (json.RawMessage, json.RawMessage, error) {
	fields := strings.Split(decision, ":")
	if len(fields) != 19 || fields[0] != "Bunker-local-pay-v1" || fields[1] != "31337" || !pin(fields[9], 32) {
		return nil, nil, ErrCall
	}
	cfg := Config{Payer: fields[2], Genesis: fields[3], Token: fields[4], Escrow: fields[5], Sponsor: fields[6], Providers: [3]string{fields[10], fields[11], fields[12]}, HourlyPerSlot: fields[13]}
	if !cfg.validTerms() || cfg.Sponsor == "" {
		return nil, nil, ErrConfig
	}
	var numbers [5]uint64
	for i, s := range fields[14:] {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != s {
			return nil, nil, ErrCall
		}
		numbers[i] = n
	}
	now := uint64(time.Now().Unix())
	if numbers[0] > maxHours || numbers[4] <= now || numbers[4] > now+180 || numbers[3] < now {
		return nil, nil, ErrCall
	}
	call := Call{Action: fields[7], ID: fields[8], Release: fields[9], Hours: uint32(numbers[0])}
	if cost != "0" {
		call.Amount = cost
	}
	p, err := cfg.method(call)
	if err != nil || p.funding() && p.amount != cost {
		return nil, nil, ErrCall
	}
	q, err := cfg.proposal(p, numbers[1], numbers[2], numbers[3])
	if err != nil || q.Digest != digest || q.PermitDigest != permitDigest {
		return nil, nil, ErrSignature
	}
	auth, err := document(cfg.Escrow, "BunkerAgentEscrow", "2", sponsoredType, map[string]string{
		"payer": cfg.Payer, "sponsor": cfg.Sponsor, "nonce": fields[15], "deadline": fields[17], "callHash": "0x" + hashWords(p.input[2:]),
	})
	if err != nil || !p.funding() {
		return auth, nil, err
	}
	permit, err := document(cfg.Token, "Bunker Token", "1", permitType, map[string]string{
		"owner": cfg.Payer, "spender": cfg.Escrow, "value": p.amount, "nonce": fields[16], "deadline": fields[17],
	})
	return auth, permit, err
}

// Keep EIP-712 field order and types in one place with the digest builder.
// Large integer fields travel as decimal strings for JavaScript signers.
func document(contract, name, version, primary string, message map[string]string) (json.RawMessage, error) {
	types := make(map[string][]map[string]string)
	var kind string
	for _, schema := range []string{domainType, primary} {
		var fields string
		kind, fields, _ = strings.Cut(strings.TrimSuffix(schema, ")"), "(")
		for _, field := range strings.Split(fields, ",") {
			typ, key, _ := strings.Cut(field, " ")
			types[kind] = append(types[kind], map[string]string{"name": key, "type": typ})
		}
	}
	return json.Marshal(map[string]any{
		"types": types, "primaryType": kind, "domain": map[string]any{"name": name, "version": version, "chainId": 31337, "verifyingContract": contract}, "message": message,
	})
}
