package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func echoTarget(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String()
}

func startCore(t *testing.T, cfg config) (bound, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan bound, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, ready) }()
	select {
	case b := <-ready:
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(3 * time.Second):
				t.Error("core shutdown hung")
			}
		})
		return b, cancel
	case err := <-done:
		cancel()
		t.Fatalf("startup: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("startup timeout")
	}
	return bound{}, cancel
}

func checkEcho(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.SetDeadline(time.Now().Add(time.Second))
			_, err = c.Write([]byte("hello\x00tunnel"))
			if err == nil {
				err = c.(*net.TCPConn).CloseWrite()
			}
			var got []byte
			if err == nil {
				got, err = io.ReadAll(c)
			}
			c.Close()
			if err == nil && string(got) == "hello\x00tunnel" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("echo/half-close failed at %s: %v", addr, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestDirectAndReverse(t *testing.T) {
	for _, mode := range []string{"direct", "reverse"} {
		t.Run(mode, func(t *testing.T) {
			maps := []mapping{{Entry: "127.0.0.1:0", Target: echoTarget(t)}}
			cfg := config{Listen: "127.0.0.1:0", Mode: mode, Token: []byte("0123456789abcdef0123456789abcdef"), Maps: maps}
			server, _ := startCore(t, cfg)
			cfg.Connect = true
			cfg.Peer = server.Peer
			client, _ := startCore(t, cfg)
			entry := client.Entries
			if mode == "reverse" {
				entry = server.Entries
			}
			checkEcho(t, entry[0])
		})
	}
}

func TestProxyProtocol(t *testing.T) {
	for _, pp := range []string{"v1", "v2"} {
		for _, mode := range []string{"direct", "reverse", "pp"} {
			t.Run(pp+"/"+mode, func(t *testing.T) {
				maps := []mapping{{Entry: "127.0.0.1:0", Target: echoTarget(t)}}
				var entry string
				if mode == "pp" {
					b, _ := startCore(t, config{Mode: "pp", ProxyProtocol: pp, Maps: maps})
					entry = b.Entries[0]
				} else {
					cfg := config{Listen: "127.0.0.1:0", Mode: mode, ProxyProtocol: pp, Token: []byte("0123456789abcdef0123456789abcdef"), Maps: maps}
					server, _ := startCore(t, cfg)
					cfg.Connect = true
					cfg.Peer = server.Peer
					client, _ := startCore(t, cfg)
					if mode == "reverse" {
						entry = server.Entries[0]
					} else {
						entry = client.Entries[0]
					}
				}
				deadline := time.Now().Add(4 * time.Second)
				var got []byte
				var err error
				for time.Now().Before(deadline) {
					c, derr := net.DialTimeout("tcp", entry, 200*time.Millisecond)
					if derr != nil {
						err = derr
						time.Sleep(25 * time.Millisecond)
						continue
					}
					c.SetDeadline(time.Now().Add(time.Second))
					_, err = c.Write([]byte("ping"))
					if err == nil {
						err = c.(*net.TCPConn).CloseWrite()
					}
					if err == nil {
						got, err = io.ReadAll(c)
					}
					c.Close()
					if err == nil && len(got) > 4 {
						break
					}
					time.Sleep(25 * time.Millisecond)
				}
				if err != nil {
					t.Fatalf("dial/read: %v", err)
				}
				if pp == "v1" {
					s := string(got)
					if !strings.HasPrefix(s, "PROXY TCP4 127.0.0.1 127.0.0.1 ") || !strings.HasSuffix(s, "\r\nping") {
						t.Fatalf("unexpected v1 payload: %q", s)
					}
				} else {
					sig := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0x00, 0x0c}
					if len(got) != 28+4 || !bytes.HasPrefix(got, sig) || !bytes.HasSuffix(got, []byte("ping")) {
						t.Fatalf("unexpected v2 payload (%d bytes): %x", len(got), got)
					}
				}
			})
		}
	}
}
