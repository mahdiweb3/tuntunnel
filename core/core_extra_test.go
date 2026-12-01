package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// Wrong token must never reach the target.
func TestRejectsWrongToken(t *testing.T) {
	maps := []mapping{{Entry: "127.0.0.1:0", Target: echoTarget(t)}}
	server, _ := startCore(t, config{Listen: "127.0.0.1:0", Mode: "direct", Token: []byte("0123456789abcdef0123456789abcdef"), Maps: maps})
	bad := config{Connect: true, Peer: server.Peer, Mode: "direct", Token: []byte("ffffffffffffffffffffffffffffffff"), Maps: maps}
	if _, err := dialPeer(context.Background(), bad, kindDirect, 0); err == nil {
		t.Fatal("wrong token accepted")
	}
}

// Reverse client must reconnect after the server restarts on the same port.
func TestReverseReconnect(t *testing.T) {
	maps := []mapping{{Entry: "127.0.0.1:0", Target: echoTarget(t)}}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	peer := l.Addr().String()
	l.Close()
	lr, _ := net.Listen("tcp", "127.0.0.1:0")
	entry := lr.Addr().String()
	lr.Close()
	maps[0].Entry = entry
	cfg := config{Listen: peer, Mode: "reverse", Token: []byte("0123456789abcdef0123456789abcdef"), Maps: maps}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, nil) }()
	ccfg := cfg
	ccfg.Connect, ccfg.Peer = true, peer
	startCore(t, ccfg)
	checkEcho(t, entry)
	cancel()
	<-done
	time.Sleep(300 * time.Millisecond)
	startCore(t, cfg)
	checkEcho(t, entry)
}

func TestValidate(t *testing.T) {
	for _, c := range []config{
		{Listen: ":1", Mode: "dtls", Token: make([]byte, 32), Maps: []mapping{{Entry: "127.0.0.1:1", Target: "127.0.0.1:2"}}},
		{Listen: ":1", Mode: "direct", Token: make([]byte, 8), Maps: []mapping{{Entry: "127.0.0.1:1", Target: "127.0.0.1:2"}}},
		{Listen: ":1", Mode: "direct", Token: make([]byte, 32)},
		{Connect: true, Mode: "direct", Token: make([]byte, 32), Maps: []mapping{{Entry: "127.0.0.1:1", Target: "127.0.0.1:2"}}},
	} {
		if c.validate() == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
