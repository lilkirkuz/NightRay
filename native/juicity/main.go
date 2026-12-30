// SPDX-License-Identifier: AGPL-3.0-only
// An unprivileged stdin-only transport using the Juicity client library.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/juicity/juicity/common"
	"github.com/nadoo/glider/pkg/log"
	"github.com/rs/zerolog"
	"io"
	"net"
	"os"
	"strconv"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/juicity"
	"github.com/juicity/juicity/config"
	"github.com/juicity/juicity/pkg/client/dialer"
	"github.com/juicity/juicity/server"
)

func main() {
	logger := zerolog.Nop()
	log.SetLogger(&logger)
	in := bufio.NewReader(os.Stdin)
	data, err := in.ReadBytes('\n')
	var opts struct {
		Server, UUID, Password, SNI, Congestion, Pin string
		Port, RemotePort                             int
	}
	if err != nil || json.Unmarshal(data, &opts) != nil || opts.Port < 1024 || opts.Port > 65535 {
		os.Exit(1)
	}
	go func() { io.Copy(io.Discard, in); os.Exit(0) }()
	if opts.SNI == "" {
		opts.SNI = opts.Server
	}
	remote := net.JoinHostPort(opts.Server, strconv.Itoa(opts.RemotePort))
	os.Setenv("QUIC_GO_DISABLE_GSO", "1")
	header := protocol.Header{IsClient: true, ProxyAddress: remote, User: opts.UUID, Password: opts.Password, Feature1: opts.Congestion,
		TlsConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: opts.SNI, NextProtos: []string{"h3"}}}
	// Juicity allows a pinned certificate chain instead of the platform CA set.
	if opts.Pin != "" {
		pin, err := hex.DecodeString(opts.Pin)
		if err != nil || len(pin) != 32 {
			os.Exit(1)
		}
		header.TlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			var chain [][]byte
			for _, cert := range state.PeerCertificates {
				chain = append(chain, cert.Raw)
			}
			if !bytes.Equal(common.GenerateCertChainHash(chain), pin) {
				return errors.New("certificate pin mismatch")
			}
			return nil
		}
		header.TlsConfig.InsecureSkipVerify = true // replaced by the mandatory pin check above
	}
	transport, err := juicity.NewDialer(dialer.NewClientDialer(&config.Config{Server: remote}), header)
	if err != nil {
		os.Exit(1)
	}
	inbound, err := server.NewMixed("mixed://127.0.0.1:"+strconv.Itoa(opts.Port), transport)
	if err != nil {
		os.Exit(1)
	}
	inbound.ListenAndServe()
}
