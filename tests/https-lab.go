// A fixed two-hop HTTPS fixture. No external destinations, trust store or key files.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type authority struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issueCA() authority {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute)}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(err)
	root, err := x509.ParseCertificate(raw)
	must(err)
	return authority{root, key}
}
func (ca authority) endpoint(serial int64, handler http.HandlerFunc) (*httptest.Server, *http.Client) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, cert, ca.root, &key.PublicKey, ca.key)
	must(err)

	roots := x509.NewCertPool()
	roots.AddCert(ca.root)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/fixture" || r.TLS == nil {
			http.Error(w, "denied", 403)
			return
		}
		handler(w, r)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	server.StartTLS()
	return server, &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
}
func main() {
	if runtime.GOOS != "linux" || os.Getenv("NR_LAB") != "isolated" {
		panic("isolated fixture only")
	}
	_, err := os.Stat("/.dockerenv")
	must(err)
	nets, err := net.Interfaces()
	must(err)
	for _, n := range nets {
		if n.Flags&net.FlagUp != 0 && n.Flags&net.FlagLoopback == 0 {
			panic("unexpected network")
		}
	}
	if len(os.Args) != 2 || (os.Args[1] != "--check" && os.Args[1] != "--interactive") {
		panic("explicit opt-in required")
	}
	time.AfterFunc(5*time.Minute, func() { os.Exit(0) })
	ca := issueCA()
	origin, up := ca.endpoint(2, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "synthetic") })
	defer origin.Close()
	var relay *httptest.Server
	var client *http.Client
	start := func() {
		if relay != nil {
			return
		}
		relay, client = ca.endpoint(3, func(w http.ResponseWriter, r *http.Request) {
			res, err := up.Get(origin.URL + "/fixture")
			if err != nil {
				http.Error(w, "upstream", 502)
				return
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || string(data) != "synthetic" {
				http.Error(w, "fixture", 502)
				return
			}
			fmt.Fprint(w, "verified fixture")
		})
		fmt.Println("started")
	}
	stop := func() {
		if relay != nil {
			relay.Close()
			relay = nil
			client = nil
		}
		fmt.Println("stopped")
	}
	defer stop()
	check := func() {
		if relay == nil {
			fmt.Println("start required")
			return
		}
		res, err := client.Get(relay.URL + "/fixture")
		must(err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		must(err)
		if string(data) != "verified fixture" {
			panic("unexpected result")
		}
		denied, err := client.Get(relay.URL + "/other")
		must(err)
		defer denied.Body.Close()
		if denied.StatusCode != 403 {
			panic("scope")
		}
		if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || !res.TLS.VerifiedChains[0][1].Equal(ca.root) {
			panic("missing CA")
		}
		fmt.Println("HTTPS fixture OK, ephemeral test CA, unrelated path rejected")
	}
	if os.Args[1] == "--check" {
		start()
		check()
		return
	}
	fmt.Println("start | check | stop | status | quit")
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 128), 128)
	for scan.Scan() {
		switch scan.Text() {
		case "start":
			start()
		case "check":
			check()
		case "stop":
			stop()
		case "status":
			fmt.Println("running", relay != nil)
		case "quit":
			return
		default:
			fmt.Println("rejected")
		}
	}
}
