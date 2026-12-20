package tor

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// Synthetic address data encodes bytes 0 through 31 and the v3 checksum.
const serviceID = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead"

func TestRegisterOffline(t *testing.T) {
	const ready = "250 OK\r\n250-DisableNetwork=1\r\n250-PublishHidServDescriptors=0\r\n250 SocksPort=0\r\n"
	const created = "250-ServiceID=" + serviceID + "\r\n250 OK\r\n"
	registerWith := func(reply string, port int) (string, string, error) {
		var sent bytes.Buffer
		host, err := register(struct {
			io.Reader
			io.Writer
		}{strings.NewReader(reply), &sent}, port)
		return host, sent.String(), err
	}
	host, sent, err := registerWith(ready+created, 41237)
	const want = "AUTHENTICATE\r\nGETCONF DisableNetwork PublishHidServDescriptors SocksPort\r\n" +
		"ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:41237\r\n"
	if err != nil || sent != want || host != serviceID+".onion" {
		t.Fatal("expected a disposable mapping to a single loopback port")
	}
	for _, response := range []string{
		"515 Authentication failed\r\n",
		strings.Replace(ready, "DisableNetwork=1", "DisableNetwork=0", 1),
		strings.Replace(ready, "HidServDescriptors=0", "HidServDescriptors=1", 1),
		strings.Replace(ready, "SocksPort=0", "SocksPort=9050", 1),
	} {
		if host, sent, err := registerWith(response+created, 41237); err != errOffline || host != "" || strings.Contains(sent, "ADD_ONION") {
			t.Fatal("registration attempted without confirmation of offline mode")
		}
	}
	for _, reply := range []string{
		strings.Replace(created, serviceID, "b"+serviceID[1:], 1),
		strings.Replace(created, serviceID, strings.ToUpper(serviceID), 1),
		strings.Replace(created, serviceID, strings.Repeat("a", 900), 1),
		strings.Replace(created, "250 OK", "250-Unexpected=value", 1),
		"551 rejected\r\n",
	} {
		if host, _, err := registerWith(ready+reply, 41237); err != errOffline || host != "" {
			t.Fatal("accepted a malformed or incomplete onion response")
		}
	}
	for _, port := range []int{0, 80, 65536} {
		if _, sent, err := registerWith(ready+created, port); err != errOffline || sent != "" {
			t.Fatal("accepted an invalid loopback port")
		}
	}
}
