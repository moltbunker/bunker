// Package tor owns a disposable, offline onion registration. It provides
// no client proxy, remote control endpoint or persistent service keys.
package tor

import (
	"bufio"
	"bytes"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"io"
	"strconv"
	"strings"
)

var errOffline = errors.New("offline onion service unavailable")

// ValidHost checks a canonical v3 address, including its version and checksum.
func ValidHost(host string) bool {
	id, ok := strings.CutSuffix(host, ".onion")
	if !ok || len(id) != 56 || strings.ToLower(id) != id {
		return false
	}
	data, err := base32.StdEncoding.DecodeString(strings.ToUpper(id))
	if err != nil || len(data) != 35 || data[34] != 3 {
		return false
	}
	input := append([]byte(".onion checksum"), data[:32]...)
	sum := sha3.Sum256(append(input, data[34]))
	return bytes.Equal(data[32:34], sum[:2])
}

// register speaks only to the child over an inherited socket. Refuse to
// create an identity until the child confirms all three offline settings.
func register(conn io.ReadWriter, port int) (string, error) {
	in := bufio.NewReaderSize(conn, 512)
	line := func() string {
		b, err := in.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(b, []byte("\r\n")) {
			return ""
		}
		return string(b[:len(b)-2])
	}
	send := func(command string) bool {
		n, err := io.WriteString(conn, command+"\r\n")
		return err == nil && n == len(command)+2
	}
	if port < 1024 || port > 65535 ||
		!send("AUTHENTICATE") || line() != "250 OK" ||
		!send("GETCONF DisableNetwork PublishHidServDescriptors SocksPort") ||
		line() != "250-DisableNetwork=1" || line() != "250-PublishHidServDescriptors=0" || line() != "250 SocksPort=0" {
		return "", errOffline
	}
	// No Detach. Tor drops the service when the controller goes away.
	if !send("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:" + strconv.Itoa(port)) {
		return "", errOffline
	}
	id, ok := strings.CutPrefix(line(), "250-ServiceID=")
	host := id + ".onion"
	if !ok || !ValidHost(host) || line() != "250 OK" {
		return "", errOffline
	}
	return host, nil
}
