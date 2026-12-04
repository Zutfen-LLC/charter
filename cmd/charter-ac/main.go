// SPDX-License-Identifier: Apache-2.0

// charter-ac is the authority checkpoint daemon (I-2): a synthetic
// qualification component with its own store and key custody, exposing
// only append/head/record over an authenticated transport. It never
// rewinds, exposes no restore or delete API, and refuses to boot a store
// whose chain does not verify.
package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func main() {
	store := flag.String("store", "", "AC store directory (required)")
	deployment := flag.String("deployment", "", "deployment identity (required on provisioning)")
	operatorKey := flag.String("operator-key", "", "guarded operator public key, hex (required on provisioning)")
	addr := flag.String("addr", "", "listen address: unix path or host:port (required)")
	tlsCert := flag.String("tls-cert", "", "TLS server certificate (optional, private-network qualification)")
	tlsKey := flag.String("tls-key", "", "TLS server key (optional)")
	flag.Parse()
	if *store == "" || *addr == "" {
		fmt.Fprintln(os.Stderr, "charter-ac: -store and -addr are required")
		os.Exit(2)
	}
	if _, err := os.Stat(filepath.Join(*store, "genesis.json")); os.IsNotExist(err) {
		if *deployment == "" || *operatorKey == "" {
			fmt.Fprintln(os.Stderr, "charter-ac: provisioning requires -deployment and -operator-key")
			os.Exit(2)
		}
		raw, err := hex.DecodeString(*operatorKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			fmt.Fprintln(os.Stderr, "charter-ac: operator key malformed")
			os.Exit(2)
		}
		g, err := authority.Provision(*store, *deployment, ed25519.PublicKey(raw))
		if err != nil {
			fmt.Fprintf(os.Stderr, "charter-ac: provisioning failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("genesis %s deployment %s\n", g.GenesisDigest, g.DeploymentID)
	}
	srv, err := authority.NewServer(*store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "charter-ac: store does not verify: %v\n", err)
		os.Exit(1)
	}
	var ln net.Listener
	network, target := "tcp", *addr
	if _, _, err := net.SplitHostPort(*addr); err != nil {
		network = "unix"
		if err := os.MkdirAll(filepath.Dir(*addr), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "charter-ac: socket directory: %v\n", err)
			os.Exit(1)
		}
	}
	ln, err = net.Listen(network, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "charter-ac: listen failed: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "charter-ac: TLS credentials: %v\n", err)
			os.Exit(1)
		}
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		})
	}
	fmt.Printf("charter-ac listening on %s\n", *addr)
	if err := srv.Serve(ln); err != nil {
		fmt.Fprintf(os.Stderr, "charter-ac: %v\n", err)
		os.Exit(1)
	}
}
