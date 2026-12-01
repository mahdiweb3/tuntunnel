package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func selfCert(t *testing.T) (cert, key, pin string) {
	d := t.TempDir()
	cert, key = filepath.Join(d, "c.pem"), filepath.Join(d, "k.pem")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
		"-days", "2", "-subj", "/CN=t", "-keyout", key, "-out", cert).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	der, _ := exec.Command("openssl", "x509", "-in", cert, "-outform", "der").Output()
	s := sha256.Sum256(der)
	_ = os.Remove
	return cert, key, hex.EncodeToString(s[:])
}

func TestCarriers(t *testing.T) {
	cert, key, pin := selfCert(t)
	for _, tr := range []string{"tcp", "tcpraw", "tcpmux", "ws", "wss", "wsmux", "wssmux"} {
		for _, mode := range []string{"direct", "reverse"} {
			t.Run(tr+"/"+mode, func(t *testing.T) {
				maps := []mapping{{Entry: "127.0.0.1:0", Target: echoTarget(t)}}
				cfg := config{Listen: "127.0.0.1:0", Mode: mode, Transport: tr, Cert: cert, Key: key,
					Token: []byte("0123456789abcdef0123456789abcdef"), Maps: maps}
				server, _ := startCore(t, cfg)
				cfg.Connect, cfg.Peer, cfg.Pin = true, server.Peer, pin
				client, _ := startCore(t, cfg)
				entry := client.Entries
				if mode == "reverse" {
					entry = server.Entries
				}
				checkEcho(t, entry[0])
				checkEcho(t, entry[0]) // second conn reuses mux session / new ws
			})
		}
	}
}
