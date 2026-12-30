// A fixed two-hop HTTPS fixture. No external destinations, trust store or key files.
package main

import (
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
func endpoint(handler http.HandlerFunc) (*httptest.Server, *http.Client) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(err)
	leaf, err := x509.ParseCertificate(raw)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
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
	origin, up := endpoint(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "synthetic") })
	defer origin.Close()
	relay, client := endpoint(func(w http.ResponseWriter, r *http.Request) {
		res, err := up.Get(origin.URL + "/fixture")
		must(err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		must(err)
		if string(data) != "synthetic" {
			panic("unexpected response")
		}
		fmt.Fprint(w, "verified fixture")
	})
	defer relay.Close()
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
	fmt.Println("HTTPS fixture OK, two ephemeral certificates, unrelated path rejected")
}
