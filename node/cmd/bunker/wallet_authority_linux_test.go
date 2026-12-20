//go:build integration && linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestDockerWalletAuthority drives the actual terminal prompts inside an
// offline, disposable container. Only the address and signatures leave it.
func TestDockerWalletAuthority(t *testing.T) {
	if os.Getenv("BUNKER_TEST_AUTHORITY") != "1" {
		t.Skip("requires isolated authority fixture")
	}
	const first = "/lab/source/owner"
	const second = "/lab/recovered/owner"
	for _, dir := range []string{"/lab/source", "/lab/recovered"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var kit [12]string
	run := func(command, path string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(master)
		if err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
			t.Fatal(err)
		}
		n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
		if err != nil {
			t.Fatal(err)
		}
		slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "/lab/bunker-authority", append([]string{command, path}, args...)...)
		var out bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, &out, io.Discard
		err = cmd.Start()
		slave.Close()
		if err != nil {
			t.Fatal("starting isolated authority")
		}
		defer func() {
			cancel()
			if cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		}()
		expect := func(prompt string) string {
			t.Helper()
			var screen strings.Builder
			buf := make([]byte, 1024)
			for screen.Len() < 8192 && ctx.Err() == nil {
				sz, err := unix.Read(master, buf)
				if err != nil || sz == 0 {
					break
				}
				screen.Write(buf[:sz])
				if strings.Contains(screen.String(), prompt) {
					return screen.String()
				}
			}
			t.Fatalf("authority stopped before %s prompt in %s", prompt, command)
			return ""
		}
		enter := func(line string) {
			if n, err := unix.Write(master, []byte(line+"\n")); err != nil || n != len(line)+1 {
				t.Fatal("could not answer terminal")
			}
		}
		phrase := "synthetic isolated fixture " + path
		create := func() {
			expect("16 characters or more: ")
			enter(phrase)
			expect("Type it again: ")
			enter(phrase)
		}
		unlock := func() {
			expect("Owner passphrase: ")
			enter(phrase)
		}
		words := func() {
			expect("Word 1: ")
			enter(strings.Join(kit[:], " "))
		}
		switch command {
		case "init":
			create()
		case "kit-make":
			unlock()
			page := expect("Press Enter when they are written down. ")
			entries := regexp.MustCompile("([0-9]{1,2})  ([a-z]+)").FindAllStringSubmatch(page, -1)
			if len(entries) != 12 {
				t.Fatal("incomplete kit")
			}
			for _, e := range entries {
				i, _ := strconv.Atoi(e[1])
				if i < 1 || i > 12 || kit[i-1] != "" {
					t.Fatal("invalid kit numbering")
				}
				kit[i-1] = e[2]
			}
			enter("")
			for range 3 {
				match := regexp.MustCompile("Word ([0-9]+): ").FindStringSubmatch(expect(": "))
				if len(match) != 2 {
					t.Fatal("no kit confirmation")
				}
				i, _ := strconv.Atoi(match[1])
				if i < 1 || i > 12 {
					t.Fatal("invalid confirmation index")
				}
				enter(kit[i-1])
			}
		case "kit-restore":
			words()
			create()
		case "wallet-address":
			unlock()
		case "wallet-sign":
			expect("Type approve to sign: ")
			enter("approve")
			unlock()
			if strings.Contains(args[0], ":reserve:") || strings.Contains(args[0], ":extend:") {
				words()
			}
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("authority %s refused", command)
		}
		return strings.TrimSpace(out.String())
	}
	owner := run("init", first)
	// A receive-only address must not change when the kit is confirmed.
	address := run("wallet-address", first)
	if len(owner) != 64 || run("kit-make", first) != owner || run("kit-restore", second) != owner {
		t.Fatal("restored owner mismatch")
	}
	if !regexp.MustCompile("^0x[0-9a-f]{40}$").MatchString(address) ||
		run("wallet-address", first, address) != address || run("wallet-address", second, address) != address {
		t.Fatal("restored account mismatch")
	}
	fmt.Println(address)
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 2048), 2048)
	path := first
	for scanner.Scan() {
		text := scanner.Text()
		if !strings.HasPrefix(text, "Bunker-local-pair-v1:31337:") && !strings.HasPrefix(text, "Bunker-local-pay-v1:31337:") {
			t.Fatal("invalid local wallet decision")
		}
		signature := run("wallet-sign", path, text)
		fmt.Println(signature)
		// Exercise the recovered wallet against the same account and on-chain nonces.
		if strings.Contains(text, ":reserve:") {
			path = second
		}
	}
	if scanner.Err() != nil {
		t.Fatal("authority request failed")
	}
}
