package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

const (
	udpFlag uint32 = 1 << 31
	udpIdle        = 90 * time.Second
)

// A length-prefixed datagram keeps its boundary over any of the stream carriers.
func readDatagram(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	p := buf[:binary.BigEndian.Uint16(hdr[:])]
	_, err := io.ReadFull(r, p)
	return p, err
}

func writeDatagram(w io.Writer, buf, p []byte) error {
	binary.BigEndian.PutUint16(buf, uint16(len(p)))
	copy(buf[2:], p)
	n, err := w.Write(buf[:len(p)+2])
	if err == nil && n != len(p)+2 {
		return io.ErrShortWrite
	}
	return err
}

func (n *node) bridgeDatagrams(peer, target net.Conn) {
	stop := context.AfterFunc(n.ctx, func() { peer.Close(); target.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer peer.Close()
		buf, frame := make([]byte, 65535), make([]byte, 65537)
		for {
			size, err := target.Read(buf)
			if err != nil {
				return
			}
			peer.SetReadDeadline(time.Now().Add(udpIdle))
			peer.SetWriteDeadline(time.Now().Add(dialWait))
			if writeDatagram(peer, frame, buf[:size]) != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		peer.SetReadDeadline(time.Now().Add(udpIdle))
		p, err := readDatagram(peer, buf)
		if err != nil {
			break
		}
		target.SetWriteDeadline(time.Now().Add(dialWait))
		if _, err = target.Write(p); err != nil {
			break
		}
	}
	target.Close()
	peer.Close()
	<-done
}

func (n *node) serveUDP(l net.PacketConn, idx uint32) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		// ponytail: fixed per-mapping queue/session limits; overload drops UDP packets.
		var mu sync.Mutex
		sessions := map[string]chan []byte{}
		buf := make([]byte, 65535)
		for {
			size, src, err := l.ReadFrom(buf)
			if err != nil {
				return
			}
			key := src.String()
			mu.Lock()
			q := sessions[key]
			if q == nil && len(sessions) < 128 {
				q = make(chan []byte, 32)
				sessions[key] = q
				n.wg.Add(1)
				go func(q chan []byte, src net.Addr, key string) {
					defer n.wg.Done()
					defer func() { mu.Lock(); delete(sessions, key); mu.Unlock() }()
					n.udpEntry(l, idx, src, q)
				}(q, src, key)
			}
			if q != nil && len(q) < cap(q) {
				q <- append([]byte(nil), buf[:size]...)
			}
			mu.Unlock()
		}
	}()
}

func (n *node) udpEntry(l net.PacketConn, idx uint32, src net.Addr, queue <-chan []byte) {
	peer, err := n.openEntry(idx | udpFlag)
	if err != nil {
		return
	}
	stop := context.AfterFunc(n.ctx, func() { peer.Close() })
	defer stop()
	done := make(chan struct{})
	peer.SetReadDeadline(time.Now().Add(udpIdle))
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			p, err := readDatagram(peer, buf)
			if err != nil {
				return
			}
			peer.SetReadDeadline(time.Now().Add(udpIdle))
			if _, err := l.WriteTo(p, src); err != nil {
				return
			}
		}
	}()
	defer func() { peer.Close(); <-done }()
	buf := make([]byte, 65537)
	for {
		select {
		case <-done:
			return
		case <-n.ctx.Done():
			return
		case p := <-queue:
			peer.SetReadDeadline(time.Now().Add(udpIdle))
			peer.SetWriteDeadline(time.Now().Add(dialWait))
			if writeDatagram(peer, buf, p) != nil {
				return
			}
		}
	}
}
