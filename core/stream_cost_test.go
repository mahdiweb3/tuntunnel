package main

import (
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

func pairBench(t *testing.T) (net.Conn, net.Conn) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	a, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	b, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	return a, b
}
func TestStreamCost(t *testing.T) {
	var wg sync.WaitGroup
	var peers []net.Conn
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	base := m.HeapAlloc
	for i := 0; i < 64; i++ {
		a, b := pairBench(t)
		c, d := pairBench(t)
		a.SetDeadline(time.Now().Add(15 * time.Second))
		d.SetDeadline(time.Now().Add(15 * time.Second))
		peers = append(peers, a, d)
		wg.Add(1)
		go func() { defer wg.Done(); splice(b, c) }()
	}
	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&m)
	t.Log("idle_heap", int64(m.HeapAlloc)-int64(base))
	start := time.Now()
	var transfers sync.WaitGroup
	for i := 0; i < len(peers); i += 2 {
		a, b := peers[i], peers[i+1]
		transfers.Add(2)
		go func() {
			defer transfers.Done()
			defer a.Close()
			_, e := a.Write(make([]byte, 1<<20))
			if e != nil {
				t.Error(e)
			}
		}()
		go func() {
			defer transfers.Done()
			defer b.Close()
			n, e := io.Copy(io.Discard, b)
			if e != nil || n != 1<<20 {
				t.Error(n, e)
			}
		}()
	}
	transfers.Wait()
	wg.Wait()
	t.Log("64MiB_ms", time.Since(start).Milliseconds())
}
