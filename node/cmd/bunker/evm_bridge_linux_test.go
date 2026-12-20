//go:build integration && linux

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestDevnetBridge lets the fixture coordinator talk to a disposable chain
// via docker exec. No listener or signing account is exposed on the bridge.
func TestDevnetBridge(t *testing.T) {
	if os.Getenv("BUNKER_TEST_EVM") != "1" {
		t.Skip("requires disposable devnet")
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		var request struct {
			ID uint64 `json:"id"`
		}
		if json.Unmarshal(scan.Bytes(), &request) != nil || request.ID == 0 {
			t.Fatal("invalid devnet request")
		}
		resp, err := c.Post("http://127.0.0.1:8545", "application/json", bytes.NewReader(scan.Bytes()))
		if err != nil {
			fmt.Printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":\"local chain unavailable\"}\n", request.ID)
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var line bytes.Buffer
		if err != nil || resp.StatusCode != http.StatusOK || json.Compact(&line, data) != nil {
			t.Fatal("invalid devnet response")
		}
		fmt.Println(line.String())
	}
	if scan.Err() != nil {
		t.Fatal("devnet input error")
	}
}
