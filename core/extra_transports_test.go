package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func selfSignedForTest(t *testing.T) (certPath, keyPath, pin string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600)
	return certPath, keyPath, hex.EncodeToString(sum[:])
}

func TestExtraCarriersTransfer(t *testing.T) {
	cert, key, pin := selfSignedForTest(t)
	tok := bytes.Repeat([]byte{0x42}, 32)
	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)

	cases := []struct {
		name   string
		tr     string
		mode   string
		secure bool
		padMax int
		qSize  int
		qFlush int
	}{
		{"httpmux-direct", "httpmux", "direct", false, 64, 0, 0},
		{"httpmux-reverse", "httpmux", "reverse", false, 32, 0, 0},
		{"httpsmux-direct", "httpsmux", "direct", true, 48, 0, 0},
		{"httpsmux-reverse", "httpsmux", "reverse", true, 0, 0, 0},
		{"quantum-direct", "quantum", "direct", true, 0, 16384, 1},
		{"quantum-reverse", "quantum", "reverse", true, 0, 4096, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			echo, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer echo.Close()
			go func() {
				for {
					c, err := echo.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						_, _ = io.Copy(c, c)
					}(c)
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			maps := []mapping{{Entry: "127.0.0.1:0", Target: echo.Addr().String(), Network: "tcp"}}
			scfg := config{
				Listen: "127.0.0.1:0", Connect: false, Mode: tc.mode, Token: tok,
				Transport: tc.tr, Pool: 4, Maps: maps,
				MimicPath: "/assets/app.js", PadMin: 8, PadMax: tc.padMax,
				QuantumSize: tc.qSize, QuantumFlushMs: tc.qFlush,
			}
			if tc.secure {
				scfg.Cert, scfg.Key = cert, key
			}
			sready := make(chan bound, 1)
			go func() { _ = run(ctx, scfg, sready) }()
			sb := <-sready

			// Anti-DPI probe check on plaintext httpmux
			if tc.tr == "httpmux" {
				pc, err := net.DialTimeout("tcp", sb.Peer, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.WriteString(pc, "GET /wrong HTTP/1.1\r\nHost: x\r\n\r\n")
				resp, _ := io.ReadAll(pc)
				pc.Close()
				if !strings.HasPrefix(string(resp), "HTTP/1.1 404 Not Found") {
					t.Fatalf("expected 404 on probe, got %q", resp)
				}
			}

			ccfg := scfg
			ccfg.Listen, ccfg.Connect, ccfg.Peer = "", true, sb.Peer
			ccfg.Cert, ccfg.Key = "", ""
			if tc.secure {
				ccfg.Pin = pin
			}
			ccfg.MimicDomain = "cdn.example.com"
			ccfg.MimicCookie = "sid=abc123"
			cready := make(chan bound, 1)
			go func() { _ = run(ctx, ccfg, cready) }()
			cb := <-cready

			var entryAddr string
			if tc.mode == "reverse" {
				entryAddr = sb.Entries[0]
				time.Sleep(150 * time.Millisecond)
			} else {
				entryAddr = cb.Entries[0]
			}
			conn, err := net.DialTimeout("tcp", entryAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go func() {
				_, _ = conn.Write(payload)
				closeWrite(conn)
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("mismatch: got %d want %d", len(got), len(payload))
			}
		})
	}
}

func TestTunValidateAndICMPChecksum(t *testing.T) {
	if err := validateTun(config{Mode: "tun", Token: bytes.Repeat([]byte{1}, 16), TunName: "tt0", TunLocal: "10.200.0.1", TunRemote: "10.200.0.2", Listen: "0.0.0.0:9000"}); err != nil {
		t.Fatal(err)
	}
	if err := validateTun(config{Mode: "tun", Token: []byte("short")}); err == nil {
		t.Fatal("expected error for short token")
	}
	pkt := []byte{8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, 'h', 'i'}
	cs := icmpChecksum(pkt)
	pkt[2], pkt[3] = byte(cs>>8), byte(cs)
	if icmpChecksum(pkt) != 0 {
		t.Fatal("invalid RFC-1071 checksum")
	}
}
