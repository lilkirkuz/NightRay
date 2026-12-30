// This process only forwards TUN traffic to the app's loopback SOCKS port.
// No downloaded settings, profile credentials, commands or file paths enter it.
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
)

func policy(port int, dns netip.Addr, ipv6 bool) []byte {
	reject := ""
	// Keep IPv6 routes captured even when the user has disabled IPv6 resolution.
	if !ipv6 {
		reject = "  - IP-CIDR6,::/0,REJECT,no-resolve\n"
	}
	return []byte(fmt.Sprintf(`
mode: rule
allow-lan: false
log-level: silent
ipv6: true
find-process-mode: off
profile:
  store-selected: false
  store-fake-ip: false
tun:
  enable: true
  stack: mixed
  mtu: 1500
  auto-route: true
  auto-detect-interface: true
  dns-hijack: ["any:53","tcp://any:53"]
  route-exclude-address: ["127.0.0.0/8","::1/128"]
dns:
  enable: true
  ipv6: %t
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: ["%s"]
sniffer:
  enable: true
  sniff:
    HTTP: {ports: [80, 8080]}
    TLS: {ports: [443, 8443]}
    QUIC: {ports: [443]}
proxies:
  - {name: Local, type: socks5, server: 127.0.0.1, port: %d, udp: true, interface-name: ""}
rules:
%s  - MATCH,Local
`, ipv6, dns.String(), port, reject))
}

func validPort(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1024 || n > 65535 {
		return 0
	}
	return n
}

func monitor(conn net.Conn, in *bufio.Reader) {
	for {
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		line, err := in.ReadString('\n')
		if err != nil || line != "ping\n" {
			return
		}
		conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if _, err := fmt.Fprintln(conn, "pong"); err != nil {
			return
		}
	}
}

func run() error {
	tmp, err := os.MkdirTemp("", "nightray-tun-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	C.SetHomeDir(tmp)
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		cfg, err := executor.ParseWithBytes(policy(17890, netip.MustParseAddr("192.0.2.1"), true))
		if err != nil {
			return err
		}
		if !cfg.General.Tun.Enable || !cfg.General.Tun.AutoRoute || len(cfg.Rules) != 1 {
			return fmt.Errorf("bad policy")
		}
		fmt.Println("Policy OK")
		return nil
	}
	if len(os.Args) != 4 || validPort(os.Args[1]) == 0 || validPort(os.Args[2]) == 0 || len(os.Args[3]) != 64 {
		return fmt.Errorf("invalid arguments")
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+os.Args[1], 4*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	in := bufio.NewReader(io.LimitReader(conn, 1<<24))
	fmt.Fprintln(conn, os.Args[3])
	line, err := in.ReadString('\n')
	ipv6 := !strings.HasPrefix(line, "start4 ")
	resolver, parseErr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(line, "start "), "start4 "), "\n"))
	if err != nil || (ipv6 && !strings.HasPrefix(line, "start ")) || parseErr != nil || !resolver.Is4() || !resolver.IsGlobalUnicast() {
		return fmt.Errorf("no handshake")
	}
	conn.SetDeadline(time.Time{})
	cfg, err := executor.ParseWithBytes(policy(validPort(os.Args[2]), resolver, ipv6))
	if err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	done := make(chan struct{})
	go func() { monitor(conn, in); close(done) }()
	defer func() { executor.Shutdown(); fmt.Fprintln(conn, "stopped") }()
	executor.ApplyConfig(cfg, true)
	if !listener.GetTunConf().Enable {
		return fmt.Errorf("tun failed")
	}
	fmt.Fprintln(conn, "ready")
	select {
	case <-done:
	case <-signals:
	}
	return nil
}
func main() {
	if run() != nil {
		os.Exit(1)
	}
}
