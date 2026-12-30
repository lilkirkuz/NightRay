// Brook runs as an ordinary user. Credentials arrive over stdin, never argv.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strconv"

	"github.com/txthinking/brook"
)

func main() {
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	var opts struct {
		Link string
		Port int
	}
	if err != nil || json.Unmarshal(line, &opts) != nil || opts.Port < 1024 || opts.Port > 65535 {
		os.Exit(1)
	}
	client, err := brook.NewBrookLink(opts.Link)
	if err != nil || client.PrepareSocks5Server("127.0.0.1:"+strconv.Itoa(opts.Port), "127.0.0.1", 0, 60) != nil {
		os.Exit(1)
	}
	go func() { io.Copy(io.Discard, in); client.Shutdown(); os.Exit(0) }()
	if client.ListenAndServe() != nil {
		os.Exit(1)
	}
}
