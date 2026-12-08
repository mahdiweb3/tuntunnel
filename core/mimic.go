package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"
)

// prefixConn keeps bytes already read into a bufio.Reader during the HTTP mimicry handshake.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func mimicDial(ctx context.Context, c net.Conn, domain, path, cookie string) (net.Conn, error) {
	if domain == "" {
		domain = "www.cloudflare.com"
	}
	if path == "" {
		path = "/cdn-cgi/trace"
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	} else {
		_ = c.SetDeadline(time.Now().Add(dialWait))
	}
	var sb strings.Builder
	sb.WriteString("GET ")
	sb.WriteString(path)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(domain)
	sb.WriteString("\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n")
	sb.WriteString("Accept: */*\r\nAccept-Encoding: gzip, deflate, br\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	if cookie != "" {
		sb.WriteString("Cookie: ")
		sb.WriteString(cookie)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(c, sb.String()); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, 4096)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(line), "HTTP/1.1 101 ") {
		return nil, errors.New("mimic: expected HTTP 101")
	}
	for i := 0; i < 64; i++ {
		line, err := br.ReadSlice('\n')
		l := string(line)
		if err != nil {
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			_ = c.SetDeadline(time.Time{})
			if br.Buffered() > 0 {
				return &prefixConn{Conn: c, r: io.MultiReader(br, c)}, nil
			}
			return c, nil
		}
	}
	return nil, errors.New("mimic: header too large")
}

func mimicServe(c net.Conn, expectPath string) (net.Conn, error) {
	_ = c.SetDeadline(time.Now().Add(dialWait))
	br := bufio.NewReaderSize(c, 4096)
	reqLine, err := br.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	parts := strings.Fields(string(reqLine))
	valid := len(parts) == 3 && parts[0] == "GET" && strings.HasPrefix(parts[2], "HTTP/1.")
	if valid && expectPath != "" && parts[1] != expectPath {
		valid = false
	}
	for i := 0; i < 64; i++ {
		line, err := br.ReadSlice('\n')
		l := string(line)
		if err != nil {
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
		if i == 63 {
			valid = false
		}
	}
	if !valid {
		_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\n404 Not Found\n")
		return nil, errors.New("mimic: probe rejected")
	}
	if _, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nServer: nginx\r\n\r\n"); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &prefixConn{Conn: c, r: io.MultiReader(br, c)}, nil
	}
	return c, nil
}

// padConn wraps a stream with [4B len][1B pad][payload][random pad] and optional burst-skipped jitter.
type padConn struct {
	net.Conn
	rmu, wmu       sync.Mutex
	left           uint32
	padLeft        int
	padMin, padMax int
	delMin, delMax int
	burstPct       int
	wbuf           []byte
}

func newPadConn(c net.Conn, padMin, padMax, delMin, delMax, burstPct int) net.Conn {
	if padMax <= 0 && delMax <= 0 {
		return c
	}
	if padMax > 255 {
		padMax = 255
	}
	if padMin < 0 {
		padMin = 0
	}
	if padMin > padMax {
		padMin = padMax
	}
	if delMin < 0 {
		delMin = 0
	}
	if delMax < delMin {
		delMax = delMin
	}
	return &padConn{Conn: c, padMin: padMin, padMax: padMax, delMin: delMin, delMax: delMax, burstPct: burstPct}
}

func (f *padConn) Read(p []byte) (int, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	for f.left == 0 {
		if f.padLeft > 0 {
			var disc [256]byte
			if _, err := io.ReadFull(f.Conn, disc[:f.padLeft]); err != nil {
				return 0, err
			}
			f.padLeft = 0
		}
		var hdr [5]byte
		if _, err := io.ReadFull(f.Conn, hdr[:]); err != nil {
			return 0, err
		}
		f.left = binary.BigEndian.Uint32(hdr[:4])
		f.padLeft = int(hdr[4])
	}
	if uint32(len(p)) > f.left {
		p = p[:f.left]
	}
	n, err := f.Conn.Read(p)
	f.left -= uint32(n)
	if f.left == 0 && f.padLeft > 0 && err == nil {
		var disc [256]byte
		if _, derr := io.ReadFull(f.Conn, disc[:f.padLeft]); derr != nil {
			return n, derr
		}
		f.padLeft = 0
	}
	return n, err
}

func (f *padConn) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	sent := 0
	for len(p) > 0 {
		n := len(p)
		if n > 64<<10 {
			n = 64 << 10
		}
		pad := 0
		if f.padMax > 0 {
			pad = f.padMin
			if f.padMax > f.padMin {
				pad += mrand.IntN(f.padMax - f.padMin + 1)
			}
		}
		need := 5 + n + pad
		if cap(f.wbuf) < need {
			f.wbuf = make([]byte, need)
		}
		b := f.wbuf[:need]
		binary.BigEndian.PutUint32(b[:4], uint32(n))
		b[4] = byte(pad)
		copy(b[5:5+n], p[:n])
		if pad > 0 {
			_, _ = rand.Read(b[5+n:])
		}
		if f.delMax > 0 && mrand.IntN(100) >= f.burstPct {
			d := f.delMin
			if f.delMax > f.delMin {
				d += mrand.IntN(f.delMax - f.delMin + 1)
			}
			if d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
		}
		if _, err := f.Conn.Write(b); err != nil {
			return sent, err
		}
		sent += n
		p = p[n:]
	}
	return sent, nil
}

// quantumConn coalesces small writes into uniform chunk sizes (or flushes after flushEvery)
// to flatten packet-size fingerprints while keeping latency bounded.
type quantumConn struct {
	net.Conn
	mu         sync.Mutex
	buf        []byte
	chunk      int
	flushEvery time.Duration
	timer      *time.Timer
	closed     bool
	werr       error
}

func newQuantumConn(c net.Conn, chunk int, flushMs int) net.Conn {
	if chunk <= 0 {
		chunk = 16384
	}
	if chunk < 512 {
		chunk = 512
	}
	if chunk > 256<<10 {
		chunk = 256 << 10
	}
	if flushMs <= 0 {
		// Gaming preset: immediate write, no timer overhead.
		return c
	}
	return &quantumConn{
		Conn:       c,
		buf:        make([]byte, 0, chunk),
		chunk:      chunk,
		flushEvery: time.Duration(flushMs) * time.Millisecond,
	}
}

func (q *quantumConn) flushLocked() error {
	if q.timer != nil {
		q.timer.Stop()
		q.timer = nil
	}
	if len(q.buf) == 0 {
		return q.werr
	}
	_, err := q.Conn.Write(q.buf)
	q.buf = q.buf[:0]
	if err != nil {
		q.werr = err
	}
	return err
}

func (q *quantumConn) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return 0, net.ErrClosed
	}
	if q.werr != nil {
		return 0, q.werr
	}
	total := len(p)
	for len(p) > 0 {
		if len(q.buf) == 0 && len(p) >= q.chunk {
			n, err := q.Conn.Write(p[:q.chunk])
			if err != nil {
				q.werr = err
				return total - len(p) + n, err
			}
			p = p[q.chunk:]
			continue
		}
		space := q.chunk - len(q.buf)
		take := len(p)
		if take > space {
			take = space
		}
		q.buf = append(q.buf, p[:take]...)
		p = p[take:]
		if len(q.buf) >= q.chunk {
			if err := q.flushLocked(); err != nil {
				return total - len(p), err
			}
		}
	}
	if len(q.buf) > 0 && q.timer == nil {
		q.timer = time.AfterFunc(q.flushEvery, func() {
			q.mu.Lock()
			if !q.closed {
				_ = q.flushLocked()
			}
			q.mu.Unlock()
		})
	}
	return total, nil
}

func (q *quantumConn) Close() error {
	q.mu.Lock()
	if !q.closed {
		_ = q.flushLocked()
		q.closed = true
	}
	q.mu.Unlock()
	return q.Conn.Close()
}
