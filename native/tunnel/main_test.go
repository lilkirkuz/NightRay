package main

import (
	"bufio"
	"fmt"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPolicyWithoutApplying(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	cfg, err := executor.ParseWithBytes(policy(18200, netip.MustParseAddr("192.0.2.1"), true))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.General.Tun.Enable || !cfg.General.Tun.AutoRoute || len(cfg.Rules) != 1 || cfg.Controller.ExternalController != "" || cfg.General.AllowLan || cfg.General.MixedPort != 0 || cfg.Proxies["Local"] == nil {
		t.Fatal("unexpected policy")
	}
	four, err := executor.ParseWithBytes(policy(18200, netip.MustParseAddr("192.0.2.1"), false))
	if err != nil || four.DNS.IPv6 || !four.General.IPv6 || len(four.Rules) != 2 || four.Rules[0].Adapter() != "REJECT" {
		t.Fatal("IPv6 policy", err)
	}
	for _, p := range []string{"0", "-3", "443", "123\n", "70000"} {
		if validPort(p) != 0 {
			t.Fatal(p)
		}
	}
}
func TestWatchdog(t *testing.T) {
	for _, action := range []string{"stop", "disconnect", "invalid"} {
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { monitor(a, bufio.NewReader(a)); close(done) }()
		fmt.Fprintln(b, "ping")
		b.SetReadDeadline(time.Now().Add(time.Second))
		if line, err := bufio.NewReader(b).ReadString('\n'); err != nil || line != "pong\n" {
			t.Fatal("missing heartbeat")
		}
		if action == "disconnect" {
			b.Close()
		} else {
			fmt.Fprintln(b, action)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal(action)
		}
		a.Close()
		b.Close()
	}
}
