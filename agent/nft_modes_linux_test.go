package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func networkNamespace(t *testing.T) string {
	t.Helper()
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(ns, "net:[") {
		t.Fatalf("cannot identify network namespace: %v", err)
	}
	return ns
}

func TestIsolatedFirewallModes(t *testing.T) {
	if os.Getenv("IRONLINE_TEST_NATIVE_NFT") != "1" {
		t.Skip("opt in only on a disposable Linux runner with nft, iproute2 and namespace privileges")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated firewall test requires root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ns := networkNamespace(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := func(role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "unshare", "-n", "--", exe, "-test.run", "^TestIsolatedFirewallModes$", "-test.v")
		cmd.Env = append(os.Environ(), "IRONLINE_NFT_CI_ROLE="+role, "IRONLINE_NFT_CI_PARENT="+ns)
		return cmd
	}
	role, parent := os.Getenv("IRONLINE_NFT_CI_ROLE"), os.Getenv("IRONLINE_NFT_CI_PARENT")
	if role == "" {
		if output, err := helper("firewall").CombinedOutput(); err != nil {
			t.Fatalf("private namespace test failed: %v\n%s", err, output)
		} else {
			t.Logf("%s", output)
		}
		return
	}
	if parent == "" || parent == ns {
		t.Fatal("refusing native traffic test without a separate network namespace")
	}
	if role == "peer" {
		fmt.Println("PEER READY", ns)
		start := bufio.NewReader(os.Stdin)
		if _, err := start.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		for _, addr := range []string{"192.0.2.2:15462", "192.0.2.3:15462"} {
			conn, err := net.ListenPacket("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go func() {
				var buf [32]byte
				for {
					n, peer, err := conn.ReadFrom(buf[:])
					if err != nil {
						return
					}
					_, _ = conn.WriteTo(buf[:n], peer)
				}
			}()
		}
		fmt.Println("PEER LISTENING")
		_, _ = io.Copy(io.Discard, start)
		return
	}
	if role != "firewall" {
		t.Fatal("unknown namespace role")
	}
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, output)
		}
	}
	peer := helper("peer")
	peerIn, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	peer.Stderr = os.Stderr
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		peerIn.Close()
		_ = peer.Wait()
	}()
	read := bufio.NewScanner(output)
	await := func(prefix string) string {
		t.Helper()
		for read.Scan() {
			if strings.HasPrefix(read.Text(), prefix) {
				return strings.TrimPrefix(read.Text(), prefix)
			}
			t.Log(read.Text())
		}
		t.Fatalf("peer did not report %s: %v", prefix, read.Err())
		return ""
	}
	peerNS := await("PEER READY ")
	peerPID := strconv.Itoa(peer.Process.Pid)
	if actual, err := os.Readlink("/proc/" + peerPID + "/ns/net"); err != nil || actual != peerNS || actual == ns || actual == parent {
		t.Fatal("refusing to attach veth to an unverified peer namespace")
	}
	run("ip", "link", "add", "iltest0", "type", "veth", "peer", "name", "iltest1")
	run("ip", "link", "set", "iltest1", "netns", peerPID)
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "iltest0")
	run("ip", "link", "set", "iltest0", "up")
	for _, addr := range []string{"192.0.2.2/24", "192.0.2.3/24"} {
		run("nsenter", "-t", peerPID, "-n", "ip", "addr", "add", addr, "dev", "iltest1")
	}
	run("nsenter", "-t", peerPID, "-n", "ip", "link", "set", "iltest1", "up")
	if _, err := io.WriteString(peerIn, "start\n"); err != nil {
		t.Fatal(err)
	}
	await("PEER LISTENING")
	deny := networkRule{netip.MustParsePrefix("192.0.2.0/24"), "deny", "out"}
	allowed := netip.MustParsePrefix("192.0.2.3/32")
	fw := newNFT()
	nftRun := fw.run
	fw.run = func(ctx context.Context, script string, args ...string) error {
		const deny = "ip daddr @denyout4 drop"
		if strings.Contains(script, deny) {
			script = strings.Replace(script, "table inet ironline {\n",
				"table inet ironline {\n  counter ci_denied { }\n", 1)
			script = strings.Replace(script, deny, "ip daddr @denyout4 counter name ci_denied drop", 1)
		}
		return nftRun(ctx, script, args...)
	}
	drops := func() int64 {
		t.Helper()
		output, err := exec.CommandContext(ctx, "nft", "-j", "list", "counter", "inet", "ironline", "ci_denied").CombinedOutput()
		if err != nil {
			t.Fatalf("read private nft counter: %v: %s", err, output)
		}
		var rules struct {
			Nftables []struct {
				Counter *struct {
					Packets int64
				}
			}
		}
		if err := json.Unmarshal(output, &rules); err != nil {
			t.Fatal(err)
		}
		for _, row := range rules.Nftables {
			if row.Counter != nil {
				return row.Counter.Packets
			}
		}
		t.Fatal("private nft deny counter missing")
		return 0
	}
	defer func() {
		if err := fw.cleanup(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	probe := func(ip string, want bool) {
		t.Helper()
		conn, err := net.DialTimeout("udp4", ip+":15462", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		const payload = "ironline-fixture"
		var got [32]byte
		n := 0
		if _, err = io.WriteString(conn, payload); err == nil {
			n, err = conn.Read(got[:])
		} else if want || !errors.Is(err, syscall.EPERM) {
			t.Fatalf("send benign traffic to %s: %v", ip, err)
		}
		if !want {
			var timeout net.Error
			if !errors.Is(err, syscall.EPERM) && !(errors.As(err, &timeout) && timeout.Timeout()) {
				t.Fatalf("expected an nft drop for %s, got %q (%v)", ip, got[:n], err)
			}
		} else if err != nil || string(got[:n]) != payload {
			t.Fatalf("expected benign traffic to %s to pass: %q (%v)", ip, got[:n], err)
		}
	}
	for _, enforce := range []bool{false, true, false} {
		if err := fw.setup(ctx, config{enforce: enforce, allow: []netip.Prefix{allowed}}, nil, deny); err != nil {
			t.Fatal(err)
		}
		probe("192.0.2.3", true)
		if enforce {
			before := drops()
			probe("192.0.2.2", false)
			if after := drops(); after <= before {
				t.Fatalf("negative probe did not hit the configured nft deny rule: %d → %d", before, after)
			}
		} else {
			probe("192.0.2.2", true)
		}
	}
	if err := fw.cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if exists, err := fw.exists(ctx); err != nil || exists {
		t.Fatalf("private IronLine table not cleaned up: %t, %v", exists, err)
	}
}
