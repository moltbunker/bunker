package base

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/sha3"
)

const maxHours = 366 * 24

// BUNKER has 18 decimals and a fixed maximum supply of 100 billion.
const supply = "100000000000000000000000000000"

func keccak(raw []byte) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(raw)
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

func data(s string) bool {
	if !strings.HasPrefix(s, "0x") || len(s)%2 != 0 {
		return false
	}
	for _, ch := range s[2:] {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func pin(s string, size int) bool {
	return len(s) == 2+size*2 && data(s) && strings.Trim(s[2:], "0") != ""
}

func (cfg Config) valid() bool {
	return pin(cfg.TokenHash, 32) && pin(cfg.EscrowHash, 32) && cfg.TokenHash != cfg.EscrowHash && cfg.validTerms()
}

func (cfg Config) validTerms() bool {
	if !pin(cfg.Genesis, 32) {
		return false
	}
	seen := make(map[string]bool)
	for _, s := range []string{cfg.Token, cfg.Escrow, cfg.Payer, cfg.Providers[0], cfg.Providers[1], cfg.Providers[2]} {
		if !pin(s, 20) || seen[s] {
			return false
		}
		seen[s] = true
	}
	if cfg.Sponsor != "" && (!pin(cfg.Sponsor, 20) || seen[cfg.Sponsor]) {
		return false
	}
	return validAmount(cfg.HourlyPerSlot)
}

// Never pass through JSON numbers or machine-sized integers for token units.
func validAmount(s string) bool {
	if s == "" || len(s) > len(supply) || len(s) == len(supply) && s > supply || s[0] == '0' {
		return false
	}
	for _, v := range s {
		if v < '0' || v > '9' {
			return false
		}
	}
	return true
}

func quantity(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func parseQuantity(s string) (uint64, error) {
	if !strings.HasPrefix(s, "0x") || len(s) > 18 {
		return 0, ErrRPC
	}
	n, err := strconv.ParseUint(s[2:], 16, 64)
	if err != nil || s != quantity(n) {
		return 0, ErrRPC
	}
	return n, nil
}

// These helpers receive only validated static ABI arguments. Each word is
// exactly 32 bytes, without a 0x prefix.
func addressWord(addr string) string { return strings.Repeat("0", 24) + addr[2:] }
func uintWord(value uint64) string   { return fmt.Sprintf("%064x", value) }

func amountWord(amount string) string {
	n, _ := new(big.Int).SetString(amount, 10)
	return fmt.Sprintf("%064x", n)
}

// Each pinned metadata string fits in one ABI data word.
func shortText(value string) string {
	return uintWord(32) + uintWord(uint64(len(value))) + hex.EncodeToString([]byte(value)) + strings.Repeat("0", 2*(32-len(value)))
}

func input(method string, args ...string) string {
	return keccak([]byte(method))[:10] + strings.Join(args, "")
}

func words(raw string, count int) ([]string, error) {
	if len(raw) != 2+64*count || !data(raw) {
		return nil, ErrRPC
	}
	out := make([]string, count)
	for i := range out {
		out[i] = raw[2+i*64 : 2+(i+1)*64]
	}
	return out, nil
}

func number(word string) *big.Int {
	n, _ := new(big.Int).SetString(word, 16)
	return n
}

func address(word string) (string, error) {
	s := "0x" + word[24:]
	if !pin(s, 20) || addressWord(s) != word {
		return "", ErrChain
	}
	return s, nil
}

type payment struct {
	action      string
	id, release string
	amount      string
	hours       uint32
	to, input   string
	proposal    Proposal
	callHash    string
}

func (p payment) funding() bool { return p.action == "reserve" || p.action == "extend" }

func (cfg Config) method(call Call) (payment, error) {
	var zero payment
	p := payment{action: call.Action, id: call.ID, release: call.Release, hours: call.Hours, amount: call.Amount, to: cfg.Escrow}
	if (p.action != "approve" || p.id != "") && !pin(p.id, 32) || p.release != "" && !pin(p.release, 32) {
		return zero, ErrCall
	}
	switch p.action {
	case "approve":
		if cfg.Sponsor != "" || p.hours != 0 || p.amount != "0" && !validAmount(p.amount) {
			return zero, ErrCall
		}
		p.to = cfg.Token
		p.input = input("approve(address,uint256)", addressWord(cfg.Escrow), amountWord(p.amount))
	case "reserve", "extend":
		if p.hours == 0 || p.hours > maxHours {
			return zero, ErrCall
		}
		rate, _ := new(big.Int).SetString(cfg.HourlyPerSlot, 10)
		total := new(big.Int).Mul(rate, big.NewInt(3*int64(p.hours))).String()
		if !validAmount(total) || p.amount != total && (p.action == "reserve" || p.amount != "") {
			return zero, ErrCall
		}
		p.amount = total
		hours := uintWord(uint64(p.hours))
		if p.action == "reserve" {
			if !pin(p.release, 32) {
				return zero, ErrCall
			}
			p.input = input("reserve(bytes32,bytes32,address,address[3],uint256,uint32)", p.id[2:], p.release[2:], addressWord(cfg.Payer),
				addressWord(cfg.Providers[0]), addressWord(cfg.Providers[1]), addressWord(cfg.Providers[2]), amountWord(cfg.HourlyPerSlot), hours)
		} else {
			p.input = input("extend(bytes32,uint32)", p.id[2:], hours)
		}
	case "activate", "refund":
		if p.hours != 0 || p.amount != "" {
			return zero, ErrCall
		}
		p.input = input(p.action+"(bytes32)", p.id[2:])
	default:
		return zero, ErrCall
	}
	return p, nil
}
