// tuntunnel-core: authenticated TCP stream bridge, direct or reverse, over any reliable stream carrier.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type mapping struct {
	Entry   string `json:"entry"`
	Target  string `json:"target"`
	Network string `json:"network,omitempty"`
}

type config struct {
	Congestion string `json:"congestion,omitempty"`
	Keepalive  int    `json:"keepalive,omitempty"`
	Listen     string `json:"listen,omitempty"`
	Connect    bool   `json:"connect"`
	Peer       string `json:"peer,omitempty"`
	Mode       string `json:"mode"`
	Token      []byte `json:"token"`
	// Transport: tcp (default), tcpraw, tcpmux, ws, wss, wsmux, wssmux.
	Transport      string    `json:"transport,omitempty"`
	CDN            string    `json:"cdn,omitempty"`
	WSPath         string    `json:"ws_path,omitempty"`
	Cert           string    `json:"cert,omitempty"` // secure transports, listening side
	Key            string    `json:"key,omitempty"`
	Pin            string    `json:"pin,omitempty"` // secure transports, dialing side: hex sha256 of server cert
	Pool           int       `json:"pool,omitempty"`
	ProxyProtocol  string    `json:"proxy_protocol,omitempty"`
	XHTTPPath      string    `json:"xhttp_path,omitempty"`
	UploadTarget   string    `json:"upload_target,omitempty"`
	DownloadListen string    `json:"download_listen,omitempty"`
	LocalTarget    string    `json:"local_target,omitempty"`
	MaxStreams     int       `json:"max_streams,omitempty"`
	RotateMinSec   int       `json:"rotate_min_sec,omitempty"`
	RotateMaxSec   int       `json:"rotate_max_sec,omitempty"`
	MimicDomain    string    `json:"mimic_domain,omitempty"`
	MimicPath      string    `json:"mimic_path,omitempty"`
	MimicCookie    string    `json:"mimic_cookie,omitempty"`
	PadMin         int       `json:"pad_min,omitempty"`
	PadMax         int       `json:"pad_max,omitempty"`
	DelayMinMs     int       `json:"delay_min_ms,omitempty"`
	DelayMaxMs     int       `json:"delay_max_ms,omitempty"`
	BurstPct       int       `json:"burst_pct,omitempty"`
	QuantumSize    int       `json:"quantum_size,omitempty"`
	QuantumFlushMs int       `json:"quantum_flush_ms,omitempty"`
	TunName        string    `json:"tun_name,omitempty"`
	TunLocal       string    `json:"tun_local,omitempty"`
	TunRemote      string    `json:"tun_remote,omitempty"`
	TunMTU         int       `json:"tun_mtu,omitempty"`
	HeartbeatSec   int       `json:"heartbeat_sec,omitempty"`
	IdleTimeoutSec int       `json:"idle_timeout_sec,omitempty"`
	Maps           []mapping `json:"maps"`
}

type bound struct {
	Peer    string
	Entries []string
}

const (
	kindControl = 'C'
	kindDirect  = 'D'
	kindReverse = 'R'
	dialWait    = 5 * time.Second
	pingEvery   = 15 * time.Second
)

func (c config) validate() error {
	if c.Mode == "split-xhttp-iran" || c.Mode == "split-xhttp-exit" {
		return validateSplitXHTTP(c)
	}
	if c.Mode == "tun" {
		return validateTun(c)
	}
	switch c.ProxyProtocol {
	case "", "off", "v1", "v2":
	default:
		return fmt.Errorf("invalid proxy_protocol %q", c.ProxyProtocol)
	}
	if c.Mode != "direct" && c.Mode != "reverse" && c.Mode != "pp" {
		return errors.New("mode must be direct, reverse, or pp")
	}
	if c.Mode == "pp" && c.ProxyProtocol != "v1" && c.ProxyProtocol != "v2" {
		return errors.New("pp mode requires proxy_protocol v1 or v2")
	}
	if c.Mode != "pp" && len(c.Token) < 16 {
		return errors.New("token must be at least 16 bytes")
	}
	if len(c.Maps) == 0 {
		return errors.New("at least one mapping required")
	}
	if c.Mode != "pp" && (c.Connect && c.Peer == "" || !c.Connect && c.Listen == "") {
		return errors.New("client needs peer, server needs listen")
	}
	for _, m := range c.Maps {
		switch m.Network {
		case "", "tcp", "udp", "both":
		default:
			return fmt.Errorf("invalid mapping network %q", m.Network)
		}
		for _, a := range []string{m.Entry, m.Target} {
			if _, _, err := net.SplitHostPort(a); err != nil {
				return fmt.Errorf("bad address %q: %v", a, err)
			}
		}
	}
	return nil
}

func mac(token, nonce []byte, kind byte, arg uint32) []byte {
	h := hmac.New(sha256.New, token)
	h.Write(nonce)
	h.Write([]byte{kind})
	binary.Write(h, binary.BigEndian, arg)
	return h.Sum(nil)
}

// dialPeer opens an authenticated connection to the server side.
func dialPeer(ctx context.Context, cfg config, kind byte, arg uint32) (net.Conn, error) {
	k, err := newCarrier(cfg)
	if err != nil {
		return nil, err
	}
	return dialVia(ctx, k, kind, arg)
}

func dialVia(ctx context.Context, k *carrier, kind byte, arg uint32) (net.Conn, error) {
	cfg := k.cfg
	c, err := k.open(ctx)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(dialWait))
	nonce := make([]byte, 16)
	if _, err = io.ReadFull(c, nonce); err == nil {
		hdr := []byte{kind, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(hdr[1:], arg)
		_, err = c.Write(append(hdr, mac(cfg.Token, nonce, kind, arg)...))
	}
	ok := []byte{0}
	if err == nil {
		_, err = io.ReadFull(c, ok)
	}
	if err == nil && ok[0] != 1 {
		err = errors.New("peer rejected authentication")
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	if kind != kindControl {
		c = k.frame(c)
	}
	return c, nil
}

// accept authenticates an inbound connection on the server side.
func accept(cfg config, c net.Conn) (byte, uint32, error) {
	c.SetDeadline(time.Now().Add(dialWait))
	nonce := make([]byte, 16)
	rand.Read(nonce)
	if _, err := c.Write(nonce); err != nil {
		return 0, 0, err
	}
	buf := make([]byte, 5+32)
	if _, err := io.ReadFull(c, buf); err != nil {
		return 0, 0, err
	}
	kind, arg := buf[0], binary.BigEndian.Uint32(buf[1:5])
	if !hmac.Equal(buf[5:], mac(cfg.Token, nonce, kind, arg)) {
		return 0, 0, errors.New("authentication failed")
	}
	if _, err := c.Write([]byte{1}); err != nil {
		return 0, 0, err
	}
	c.SetDeadline(time.Time{})
	return kind, arg, nil
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}

type onlyW struct{ io.Writer }
type onlyR struct{ io.Reader }

// Framed transports cannot splice; bound memory held by idle streams.
var copyBufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, plainSrc := src.(*net.TCPConn)
		_, plainDst := dst.(*net.TCPConn)
		if plainSrc && plainDst {
			io.Copy(dst, src)
		} else {
			buf := copyBufs.Get().(*[]byte)
			io.CopyBuffer(onlyW{dst}, onlyR{src}, *buf)
			copyBufs.Put(buf)
		}
		closeWrite(dst)
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

type node struct {
	car     *carrier
	cfg     config
	ctx     context.Context
	wg      sync.WaitGroup
	mu      sync.Mutex
	control net.Conn
	ctrlMu  sync.Mutex
	nextID  uint32
	pending map[uint32]chan net.Conn
	closers []io.Closer
}

func (n *node) track(c io.Closer) {
	n.mu.Lock()
	n.closers = append(n.closers, c)
	n.mu.Unlock()
}

func (n *node) serve(l net.Listener, handle func(net.Conn)) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.wg.Add(1)
			go func() { defer n.wg.Done(); handle(c) }()
		}
	}()
}

func (n *node) bridgeTarget(idx uint32, peer net.Conn) {
	defer peer.Close()
	udp := idx&udpFlag != 0
	idx &^= udpFlag
	if uint64(idx) >= uint64(len(n.cfg.Maps)) {
		return
	}
	m := n.cfg.Maps[idx]
	proto := "tcp"
	if udp {
		if m.Network != "udp" && m.Network != "both" {
			return
		}
		proto = "udp"
	} else if m.Network == "udp" {
		return
	}
	d := net.Dialer{Timeout: dialWait}
	t, err := d.DialContext(n.ctx, proto, m.Target)
	if err != nil {
		log.Printf("target: %v", err)
		return
	}
	defer t.Close()
	if udp {
		n.bridgeDatagrams(peer, t)
	} else {
		splice(peer, t)
	}
}

// server side: authenticated inbound peer connections
func (n *node) onPeer(c net.Conn) {
	kind, arg, err := accept(n.cfg, c)
	if err != nil {
		log.Printf("peer %s: %v", c.RemoteAddr(), err)
		c.Close()
		return
	}
	if kind != kindControl {
		c = n.car.frame(c)
	}
	switch {
	case kind == kindDirect && n.cfg.Mode == "direct":
		n.bridgeTarget(arg, c)
	case kind == kindControl && n.cfg.Mode == "reverse":
		n.mu.Lock()
		if n.control != nil {
			n.control.Close()
		}
		n.control = c
		n.mu.Unlock()
		log.Printf("reverse control connected from %s", c.RemoteAddr())
		io.Copy(io.Discard, c) // returns when the client goes away
		n.mu.Lock()
		if n.control == c {
			n.control = nil
		}
		n.mu.Unlock()
		c.Close()
	case kind == kindReverse && n.cfg.Mode == "reverse":
		n.mu.Lock()
		ch := n.pending[arg]
		delete(n.pending, arg)
		if ch != nil {
			ch <- c
		}
		n.mu.Unlock()
		if ch == nil {
			c.Close()
		}
	default:
		c.Close()
	}
}

func (n *node) sendControl(id, idx uint32) error {
	n.mu.Lock()
	c := n.control
	n.mu.Unlock()
	if c == nil {
		return errors.New("no reverse peer connected")
	}
	msg := make([]byte, 8)
	binary.BigEndian.PutUint32(msg, id)
	binary.BigEndian.PutUint32(msg[4:], idx)
	n.ctrlMu.Lock()
	defer n.ctrlMu.Unlock()
	c.SetWriteDeadline(time.Now().Add(dialWait))
	_, err := c.Write(msg)
	if err != nil {
		c.Close()
	}
	return err
}

// openEntry opens a carrier stream in either initiation topology.
func (n *node) openEntry(idx uint32) (net.Conn, error) {
	if n.cfg.Connect {
		return dialVia(n.ctx, n.car, kindDirect, idx)
	}
	n.mu.Lock()
	n.nextID++
	if n.nextID == 0 {
		n.nextID++
	}
	id := n.nextID
	ch := make(chan net.Conn, 1)
	n.pending[id] = ch
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.pending, id)
		select {
		case p := <-ch:
			p.Close()
		default:
		}
		n.mu.Unlock()
	}()
	if err := n.sendControl(id, idx); err != nil {
		return nil, err
	}
	timer := time.NewTimer(2 * dialWait)
	defer timer.Stop()
	select {
	case p := <-ch:
		return p, nil
	case <-timer.C:
		return nil, errors.New("reverse peer timed out")
	case <-n.ctx.Done():
		return nil, n.ctx.Err()
	}
}

func proxyHeader(proto string, src, dst net.Addr) ([]byte, error) {
	sa, ok1 := src.(*net.TCPAddr)
	da, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, errors.New("proxy protocol requires TCP addresses")
	}
	sip, dip := sa.IP, da.IP
	if s4, d4 := sip.To4(), dip.To4(); s4 != nil && d4 != nil {
		sip, dip = s4, d4
	} else {
		sip, dip = sip.To16(), dip.To16()
	}
	if proto == "v1" {
		fam := "TCP6"
		if len(sip) == 4 {
			fam = "TCP4"
		}
		return []byte(fmt.Sprintf("PROXY %s %s %s %d %d\r\n", fam, sip, dip, sa.Port, da.Port)), nil
	}
	if proto != "v2" {
		return nil, fmt.Errorf("unsupported proxy protocol %q", proto)
	}
	sig := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21}
	if len(sip) == 4 {
		buf := make([]byte, 28)
		copy(buf, sig)
		buf[13] = 0x11
		binary.BigEndian.PutUint16(buf[14:16], 12)
		copy(buf[16:20], sip)
		copy(buf[20:24], dip)
		binary.BigEndian.PutUint16(buf[24:26], uint16(sa.Port))
		binary.BigEndian.PutUint16(buf[26:28], uint16(da.Port))
		return buf, nil
	}
	buf := make([]byte, 52)
	copy(buf, sig)
	buf[13] = 0x21
	binary.BigEndian.PutUint16(buf[14:16], 36)
	copy(buf[16:32], sip)
	copy(buf[32:48], dip)
	binary.BigEndian.PutUint16(buf[48:50], uint16(sa.Port))
	binary.BigEndian.PutUint16(buf[50:52], uint16(da.Port))
	return buf, nil
}

func (n *node) tcpEntry(idx uint32, c net.Conn) {
	p, err := n.openEntry(idx)
	if err != nil {
		log.Printf("peer: %v", err)
		c.Close()
		return
	}
	if n.cfg.ProxyProtocol == "v1" || n.cfg.ProxyProtocol == "v2" {
		hdr, err := proxyHeader(n.cfg.ProxyProtocol, c.RemoteAddr(), c.LocalAddr())
		if err != nil {
			log.Printf("proxy header: %v", err)
			p.Close()
			c.Close()
			return
		}
		p.SetWriteDeadline(time.Now().Add(dialWait))
		_, err = p.Write(hdr)
		p.SetWriteDeadline(time.Time{})
		if err != nil {
			log.Printf("proxy header write: %v", err)
			p.Close()
			c.Close()
			return
		}
	}
	splice(c, p)
}

// client side, reverse mode: keep a control connection, open data streams on request
func (n *node) reverseLoop() {
	defer n.wg.Done()
	backoff := 200 * time.Millisecond
	for n.ctx.Err() == nil {
		c, err := dialVia(n.ctx, n.car, kindControl, 0)
		if err != nil {
			log.Printf("control: %v", err)
			select {
			case <-time.After(backoff):
			case <-n.ctx.Done():
				return
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 200 * time.Millisecond
		n.track(c)
		stop := make(chan struct{})
		go func() {
			select {
			case <-n.ctx.Done():
			case <-stop:
			}
			c.Close()
		}()
		msg := make([]byte, 8)
		for {
			c.SetReadDeadline(time.Now().Add(3 * pingEvery))
			if _, err := io.ReadFull(c, msg); err != nil {
				break
			}
			id, idx := binary.BigEndian.Uint32(msg), binary.BigEndian.Uint32(msg[4:])
			if id == 0 {
				continue // ping
			}
			n.wg.Add(1)
			go func() {
				defer n.wg.Done()
				p, err := dialVia(n.ctx, n.car, kindReverse, id)
				if err != nil {
					log.Printf("peer: %v", err)
					return
				}
				n.bridgeTarget(idx, p)
			}()
		}
		close(stop)
	}
}

func (n *node) pingLoop() {
	defer n.wg.Done()
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
			n.sendControl(0, 0)
		}
	}
}

func (n *node) ppEntry(target, proto string, c net.Conn) {
	t, err := (&net.Dialer{Timeout: dialWait}).DialContext(n.ctx, "tcp", target)
	if err != nil {
		log.Printf("pp target: %v", err)
		c.Close()
		return
	}
	hdr, err := proxyHeader(proto, c.RemoteAddr(), c.LocalAddr())
	if err != nil {
		log.Printf("proxy header: %v", err)
		t.Close()
		c.Close()
		return
	}
	t.SetWriteDeadline(time.Now().Add(dialWait))
	_, err = t.Write(hdr)
	t.SetWriteDeadline(time.Time{})
	if err != nil {
		log.Printf("proxy header write: %v", err)
		t.Close()
		c.Close()
		return
	}
	splice(c, t)
}

func (n *node) ppUDP(l net.PacketConn, target string) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		var mu sync.Mutex
		sessions := map[string]net.Conn{}
		buf := make([]byte, 65535)
		for {
			size, src, err := l.ReadFrom(buf)
			if err != nil {
				return
			}
			key := src.String()
			mu.Lock()
			up := sessions[key]
			if up == nil && len(sessions) < 128 {
				if c, derr := (&net.Dialer{Timeout: dialWait}).DialContext(n.ctx, "udp", target); derr == nil {
					up = c
					sessions[key] = c
					n.track(c)
					n.wg.Add(1)
					go func(c net.Conn, src net.Addr, key string) {
						defer n.wg.Done()
						defer func() { mu.Lock(); delete(sessions, key); mu.Unlock(); c.Close() }()
						rbuf := make([]byte, 65535)
						for {
							c.SetReadDeadline(time.Now().Add(60 * time.Second))
							rn, rerr := c.Read(rbuf)
							if rerr != nil {
								return
							}
							if _, werr := l.WriteTo(rbuf[:rn], src); werr != nil {
								return
							}
						}
					}(c, src, key)
				}
			}
			mu.Unlock()
			if up != nil {
				up.SetWriteDeadline(time.Now().Add(dialWait))
				up.Write(buf[:size])
			}
		}
	}()
}

func run(ctx context.Context, cfg config, ready chan<- bound) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.Mode == "split-xhttp-iran" || cfg.Mode == "split-xhttp-exit" {
		return runSplitXHTTP(ctx, cfg, ready)
	}
	if cfg.Mode == "tun" {
		return runTun(ctx, cfg, ready)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.Mode == "pp" {
		n := &node{cfg: cfg, ctx: ctx}
		var b bound
		defer func() {
			cancel()
			n.mu.Lock()
			for _, c := range n.closers {
				c.Close()
			}
			n.mu.Unlock()
			n.wg.Wait()
		}()
		for _, m := range cfg.Maps {
			addr, target := m.Entry, m.Target
			if m.Network != "udp" {
				l, err := net.Listen("tcp", addr)
				if err != nil {
					return err
				}
				n.track(l)
				addr = l.Addr().String()
				n.serve(l, func(c net.Conn) { n.ppEntry(target, cfg.ProxyProtocol, c) })
			}
			if m.Network == "udp" || m.Network == "both" {
				l, err := net.ListenPacket("udp", addr)
				if err != nil {
					return err
				}
				n.track(l)
				addr = l.LocalAddr().String()
				n.ppUDP(l, target)
			}
			b.Entries = append(b.Entries, addr)
		}
		if ready != nil {
			ready <- b
		}
		<-ctx.Done()
		return nil
	}
	car, err := newCarrier(cfg)
	if err != nil {
		return err
	}
	n := &node{cfg: cfg, ctx: ctx, car: car, pending: map[uint32]chan net.Conn{}}
	var b bound
	defer func() {
		cancel()
		n.car.close()
		n.mu.Lock()
		for _, c := range n.closers {
			c.Close()
		}
		if n.control != nil {
			n.control.Close()
		}
		n.mu.Unlock()
		n.wg.Wait()
	}()
	if !cfg.Connect && car.masque() {
		if b.Peer, err = n.serveMasque(); err != nil {
			return err
		}
	} else if !cfg.Connect {
		lc := net.ListenConfig{Control: car.control}
		l, err := lc.Listen(ctx, "tcp", cfg.Listen)
		if err != nil {
			return err
		}
		n.track(l)
		b.Peer = l.Addr().String()
		n.servePeers(l)
	}
	entrySide := cfg.Connect == (cfg.Mode == "direct")
	if entrySide {
		for i, m := range cfg.Maps {
			addr, idx := m.Entry, uint32(i)
			if m.Network != "udp" {
				l, err := net.Listen("tcp", addr)
				if err != nil {
					return err
				}
				n.track(l)
				addr = l.Addr().String()
				n.serve(l, func(c net.Conn) { n.tcpEntry(idx, c) })
			}
			if m.Network == "udp" || m.Network == "both" {
				l, err := net.ListenPacket("udp", addr)
				if err != nil {
					return err
				}
				n.track(l)
				addr = l.LocalAddr().String()
				n.serveUDP(l, idx)
			}
			b.Entries = append(b.Entries, addr)
		}
	}
	if cfg.Connect && cfg.Mode == "reverse" {
		n.wg.Add(1)
		go n.reverseLoop()
	}
	if !cfg.Connect && cfg.Mode == "reverse" {
		n.wg.Add(1)
		go n.pingLoop()
	}
	if ready != nil {
		ready <- b
	}
	<-ctx.Done()
	return nil
}

func load(path string) (config, error) {
	var cfg config
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &cfg)
	}
	if err == nil {
		err = cfg.validate()
	}
	return cfg, err
}

func main() {
	cfgPath := flag.String("config", "", "config JSON")
	check := flag.String("check", "", "validate config JSON and exit")
	cdnSupport := flag.Bool("cdn-support", false, "check CDN support and exit")
	udpSupport := flag.Bool("udp-support", false, "check UDP mapping support and exit")
	ppSupport := flag.Bool("proxy-protocol-support", false, "check Proxy Protocol support and exit")
	watchSupport := flag.Bool("watch-support", false, "check authenticated split probe support")
	splitSupport := flag.Bool("split-xhttp-support", false, "check Split-XHTTP support and exit")
	profileSupport := flag.Bool("profile-support", false, "check CUBIC and carrier keepalive support")
	ccSupport := flag.Bool("socket-cc-support", false, "check per-carrier congestion support")
	extraSupport := flag.Bool("extra-transports-support", false, "check httpmux/httpsmux/quantum/tun support and exit")
	ext := flag.Bool("extended-support", false, "SSH-WS and MASQUE")
	flag.Parse()
	if *ext || *watchSupport || *profileSupport || *ccSupport || *cdnSupport || *udpSupport || *ppSupport || *splitSupport || *extraSupport {
		return
	}
	if *check != "" {
		cfg, err := load(*check)
		if err == nil && cfg.Mode != "pp" && cfg.Mode != "split-xhttp-iran" && cfg.Mode != "split-xhttp-exit" && cfg.Mode != "tun" {
			_, err = newCarrier(cfg)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid:", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	}
	cfg, err := load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan bound, 1)
	go func() {
		b := <-ready
		log.Printf("tuntunnel-core %s ready peer=%s entries=%v", cfg.Mode, b.Peer, b.Entries)
	}()
	if err := run(ctx, cfg, ready); err != nil {
		log.Fatal(err)
	}
}
