package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	iffTun   = 0x0001
	iffNoPi  = 0x1000
	tunSetIf = 0x400454ca
)

func tunOpen(name string) (*os.File, error) {
	if len(name) == 0 || len(name) >= 16 {
		return nil, fmt.Errorf("invalid tun_name %q", name)
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var ifr [40]byte
	copy(ifr[:16], name)
	binary.LittleEndian.PutUint16(ifr[16:], iffTun|iffNoPi)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIf, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		_ = syscall.Close(fd)
		return nil, e
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

func validateTun(c config) error {
	if len(c.Token) < 16 {
		return errors.New("tun mode requires token >= 16 bytes")
	}
	if len(c.TunName) == 0 || len(c.TunName) >= 16 {
		return errors.New("tun_name must be 1..15 chars")
	}
	if net.ParseIP(c.TunLocal) == nil || net.ParseIP(c.TunRemote) == nil {
		return errors.New("tun_local and tun_remote must be valid IP addresses")
	}
	if c.Connect && c.Peer == "" || !c.Connect && c.Listen == "" {
		return errors.New("tun client needs peer, server needs listen")
	}
	return nil
}

func setupTunLink(name, local, remote string, mtu int) error {
	if mtu < 576 || mtu > 65535 {
		mtu = 1420
	}
	if out, err := exec.Command("ip", "addr", "replace", local, "peer", remote, "dev", name).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr: %v: %s", err, out)
	}
	if out, err := exec.Command("ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "txqueuelen", "10000", "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link: %v: %s", err, out)
	}
	return nil
}

// bridgeTun pumps raw IP packets between tun and an authenticated stream conn using 2-byte length framing.
// Length 0 is a heartbeat keepalive frame.
func bridgeTun(ctx context.Context, tun *os.File, peer net.Conn, hb, idle time.Duration) {
	stop := context.AfterFunc(ctx, func() { _ = peer.Close() })
	defer stop()
	var wmu sync.Mutex
	writeFrame := func(frame, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = peer.SetWriteDeadline(time.Now().Add(dialWait))
		return writeDatagram(peer, frame, payload)
	}
	done := make(chan struct{})
	// Heartbeat sender
	if hb > 0 {
		go func() {
			t := time.NewTicker(hb)
			defer t.Stop()
			var zero [2]byte
			for {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case <-t.C:
					if writeFrame(zero[:], nil) != nil {
						_ = peer.Close()
						return
					}
				}
			}
		}()
	}
	// peer -> tun
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			if idle > 0 {
				_ = peer.SetReadDeadline(time.Now().Add(idle))
			}
			p, err := readDatagram(peer, buf)
			if err != nil {
				return
			}
			if len(p) == 0 {
				continue // heartbeat
			}
			if _, err := tun.Write(p); err != nil {
				return
			}
		}
	}()
	// tun -> peer
	buf := make([]byte, 65535)
	frame := make([]byte, 65537)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			break
		}
		select {
		case <-done:
			goto exit
		case <-ctx.Done():
			goto exit
		default:
		}
		if writeFrame(frame, buf[:n]) != nil {
			break
		}
	}
exit:
	_ = peer.Close()
	<-done
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func runTunICMP(ctx context.Context, cfg config, tun *os.File, ready chan<- bound) error {
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	var peerIP net.IP
	if cfg.Connect {
		host := cfg.Peer
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		peerIP = net.ParseIP(host).To4()
		if peerIP == nil {
			return fmt.Errorf("ipx-icmp peer must be IPv4: %q", cfg.Peer)
		}
	}
	if ready != nil {
		ready <- bound{Peer: cfg.TunLocal + "->" + cfg.TunRemote, Entries: []string{cfg.TunName}}
	}
	// Derive 8-byte session tag from token so stray ICMP pings are ignored.
	h := hmac.New(sha256.New, cfg.Token)
	h.Write([]byte("ipx-icmp"))
	tag := h.Sum(nil)[:8]
	var mu sync.Mutex
	var seq uint16
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// ICMP header (8B) + tag (8B)
			if n < 16 || string(buf[8:16]) != string(tag) {
				continue
			}
			if ipAddr, ok := addr.(*net.IPAddr); ok {
				mu.Lock()
				peerIP = ipAddr.IP.To4()
				mu.Unlock()
			}
			if n > 16 {
				_, _ = tun.Write(buf[16:n])
			}
		}
	}()
	buf := make([]byte, 65535)
	pkt := make([]byte, 65535)
	icmpType := byte(8) // echo request
	if !cfg.Connect {
		icmpType = 0 // echo reply
	}
	for {
		n, err := tun.Read(buf)
		if err != nil {
			return nil
		}
		mu.Lock()
		dst := peerIP
		mu.Unlock()
		if dst == nil || 16+n > len(pkt) {
			continue
		}
		seq++
		pkt[0] = icmpType
		pkt[1] = 0
		pkt[2] = 0
		pkt[3] = 0
		binary.BigEndian.PutUint16(pkt[4:6], binary.BigEndian.Uint16(tag[:2]))
		binary.BigEndian.PutUint16(pkt[6:8], seq)
		copy(pkt[8:16], tag)
		copy(pkt[16:16+n], buf[:n])
		binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt[:16+n]))
		_, _ = pc.WriteTo(pkt[:16+n], &net.IPAddr{IP: dst})
	}
}

func runTun(ctx context.Context, cfg config, ready chan<- bound) error {
	tun, err := tunOpen(cfg.TunName)
	if err != nil {
		return err
	}
	defer tun.Close()
	if err := setupTunLink(cfg.TunName, cfg.TunLocal, cfg.TunRemote, cfg.TunMTU); err != nil {
		return err
	}
	stopTun := context.AfterFunc(ctx, func() { _ = tun.Close() })
	defer stopTun()
	if cfg.Transport == "ipx-icmp" {
		return runTunICMP(ctx, cfg, tun, ready)
	}
	carCfg := cfg
	if carCfg.Transport == "" || carCfg.Transport == "tun" {
		carCfg.Transport = "tcpraw"
	}
	car, err := newCarrier(carCfg)
	if err != nil {
		return err
	}
	defer car.close()
	hb := time.Duration(cfg.HeartbeatSec) * time.Second
	if hb <= 0 {
		hb = 15 * time.Second
	}
	idle := time.Duration(cfg.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = 90 * time.Second
	}
	if !cfg.Connect {
		l, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		defer l.Close()
		stopL := context.AfterFunc(ctx, func() { _ = l.Close() })
		defer stopL()
		if ready != nil {
			ready <- bound{Peer: l.Addr().String(), Entries: []string{cfg.TunName}}
		}
		var activeMu sync.Mutex
		var active net.Conn
		for {
			c, err := l.Accept()
			if err != nil {
				return nil
			}
			tuneConn(c, car.raw, car.keepalive())
			go func(c net.Conn) {
				if car.tlsServer != nil {
					t := tls.Server(c, car.tlsServer)
					if err := t.HandshakeContext(ctx); err != nil {
						c.Close()
						return
					}
					c = t
				}
				kind, _, err := accept(carCfg, c)
				if err != nil || kind != kindControl {
					c.Close()
					return
				}
				activeMu.Lock()
				if active != nil {
					_ = active.Close()
				}
				active = c
				activeMu.Unlock()
				bridgeTun(ctx, tun, c, hb, idle)
			}(c)
		}
	}
	if ready != nil {
		ready <- bound{Peer: cfg.Peer, Entries: []string{cfg.TunName}}
	}
	for ctx.Err() == nil {
		c, err := dialPeer(ctx, carCfg, kindControl, 0)
		if err != nil {
			log.Printf("tun dial: %v", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				continue
			}
		}
		bridgeTun(ctx, tun, c, hb, idle)
	}
	return nil
}
