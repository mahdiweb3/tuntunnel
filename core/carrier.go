// Carriers for tuntunnel-core: tcp, tcpraw, tcpmux, ws, wss, wsmux, wssmux. No external tunnel engine involved.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/xtaci/smux"
)

type carrier struct {
	cfg             config
	ws, mux, secure bool
	raw             bool
	mimic, quantum  bool
	tlsServer       *tls.Config
	tlsClient       *tls.Config
	httpClient      *http.Client
	mu              sync.Mutex
	sess            []*smux.Session
	rr              int
}

var wsPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_~-]+)*/?$`)

func newCarrier(cfg config) (*carrier, error) {
	if cfg.Keepalive < 0 || cfg.Keepalive > 600 {
		return nil, errors.New("invalid TCP keepalive")
	}
	if cfg.Congestion != "" && cfg.Congestion != "bbr" && cfg.Congestion != "bbr3" && cfg.Congestion != "cubic" {
		return nil, errors.New("unsupported TCP congestion control")
	}
	k := &carrier{cfg: cfg}
	switch cfg.Transport {
	case "", "tcp":
	case "tcpraw":
		k.raw = true
	case "tcpmux":
		k.mux = true
	case "ws":
		k.ws = true
	case "wss":
		k.ws, k.secure = true, true
	case "wsmux":
		k.ws, k.mux = true, true
	case "wssmux":
		k.ws, k.mux, k.secure = true, true, true
	case "httpmux":
		k.mimic, k.mux, k.raw = true, true, true
	case "httpsmux":
		k.mimic, k.mux, k.secure, k.raw = true, true, true, true
	case "masque-udp", "masque-ip":
		k.secure = true
	case "ssh-ws":
		k.ws, k.secure = true, true
	case "quantum":
		k.quantum, k.mux, k.secure, k.raw = true, true, true, true
	default:
		return nil, fmt.Errorf("unknown transport %q", cfg.Transport)
	}
	if cfg.WSPath != "" && (!k.ws || !wsPathPattern.MatchString(cfg.WSPath)) {
		return nil, errors.New("invalid WebSocket path")
	}
	if cfg.CDN != "" {
		u, err := url.Parse(cfg.CDN)
		if !k.ws || !cfg.Connect || err != nil || u.Scheme != "wss" || u.Hostname() == "" ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
			!wsPathPattern.MatchString(u.Path) || u.Path != cfg.WSPath {
			return nil, errors.New("CDN requires a wss URL with matching WebSocket path")
		}
		k.tlsClient = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if k.secure && cfg.CDN == "" {
		if cfg.Connect {
			pin, err := hex.DecodeString(cfg.Pin)
			if err != nil || len(pin) != sha256.Size {
				return nil, errors.New("secure transport needs pin = hex sha256 of server certificate")
			}
			k.tlsClient = &tls.Config{
				MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"},
				ClientSessionCache: tls.NewLRUClientSessionCache(64),
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return errors.New("no server certificate")
					}
					if sum := sha256.Sum256(raw[0]); string(sum[:]) != string(pin) {
						return errors.New("server certificate pin mismatch")
					}
					return nil
				},
			}
		} else {
			cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
			if err != nil {
				return nil, err
			}
			k.tlsServer = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
		}
	}
	if k.masque() {
		for _, t := range []*tls.Config{k.tlsClient, k.tlsServer} {
			if t != nil {
				t.NextProtos = []string{"h3"}
			}
		}
	}
	if k.ws {
		d := k.dialer()
		k.httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
			DialContext: d.DialContext, TLSClientConfig: k.tlsClient,
			TLSHandshakeTimeout: dialWait, DisableCompression: true, DisableKeepAlives: true,
		}}
	}
	return k, nil
}

func (k *carrier) close() {
	k.mu.Lock()
	for _, s := range k.sess {
		s.Close()
	}
	k.sess = nil
	k.mu.Unlock()
}

// Keep Linux buffer autotuning; tcpraw requests BBR and QUICKACK when supported.
func tuneFd(fd uintptr, raw bool) {
	f := int(fd)
	if raw {
		syscall.SetsockoptString(f, syscall.IPPROTO_TCP, 13, "bbr") // TCP_CONGESTION
		syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 12, 1)        // TCP_QUICKACK
	}
	syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 1, 1)      // TCP_NODELAY
	syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, 18, 30000) // TCP_USER_TIMEOUT 30s
	// ponytail: let Linux TCP autotuning scale window freely; locking SO_RCVBUF/SNDBUF caps rwin at 64K post-accept
}

func (k *carrier) keepalive() time.Duration {
	if k.cfg.Keepalive == 0 {
		return 30 * time.Second
	}
	return time.Duration(k.cfg.Keepalive) * time.Second
}

func tuneConn(c net.Conn, raw bool, period time.Duration) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(period)
		if rc, err := tc.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) { tuneFd(fd, raw) })
		}
	}
}

type tunedListener struct {
	net.Listener
	period time.Duration
	raw    bool
}

func (l tunedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		tuneConn(c, l.raw, l.period)
	}
	return c, err
}

func (k *carrier) control(_, _ string, rc syscall.RawConn) error {
	var sockErr error
	err := rc.Control(func(fd uintptr) {
		tuneFd(fd, k.raw)
		if k.cfg.Congestion != "" {
			sockErr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, k.cfg.Congestion)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func (k *carrier) dialer() *net.Dialer {
	return &net.Dialer{Timeout: dialWait, KeepAlive: k.keepalive(), Control: k.control}
}

// fconn adds a real half-close to carriers that lack one (smux, ws): [4B len][data], len=0xFFFFFFFF = EOF.
type fconn struct {
	net.Conn
	rmu, wmu sync.Mutex
	left     uint32
	eof      bool
	closed   bool
	buf      []byte
}

const fin = 0xFFFFFFFF

func (k *carrier) frame(c net.Conn) net.Conn {
	if !k.mux && !k.ws && !k.masque() {
		return c
	}
	return &fconn{Conn: c}
}

func (f *fconn) Read(p []byte) (int, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	if f.eof {
		return 0, io.EOF
	}
	for f.left == 0 {
		var h [4]byte
		if _, err := io.ReadFull(f.Conn, h[:]); err != nil {
			return 0, err
		}
		if n := binary.BigEndian.Uint32(h[:]); n == fin {
			f.eof = true
			return 0, io.EOF
		} else {
			f.left = n
		}
	}
	if uint32(len(p)) > f.left {
		p = p[:f.left]
	}
	n, err := f.Conn.Read(p)
	f.left -= uint32(n)
	return n, err
}

func (f *fconn) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.closed {
		return 0, io.ErrClosedPipe
	}
	sent := 0
	for len(p) > 0 {
		n := len(p)
		if n > 256<<10 {
			n = 256 << 10
		}
		if cap(f.buf) < n+4 {
			f.buf = make([]byte, n+4)
		}
		b := f.buf[:n+4]
		binary.BigEndian.PutUint32(b, uint32(n))
		copy(b[4:], p[:n])
		if _, err := f.Conn.Write(b); err != nil {
			return sent, err
		}
		sent += n
		p = p[n:]
	}
	return sent, nil
}

func (f *fconn) CloseWrite() error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	_, err := f.Conn.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	return err
}

// notifyConn lets the ws http handler block until the connection is really done.
type notifyConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *notifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func smuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	// ponytail: 16 MiB/session + 4 MiB/stream still covers ~500 Mbps x 250 ms BDP; 128/16 MiB let one
	// busy tunnel balloon to >1 GiB RSS with pool=48.
	c.MaxReceiveBuffer = 16 << 20
	c.MaxStreamBuffer = 4 << 20
	c.MaxFrameSize = 32768
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 40 * time.Second
	return c
}

func (k *carrier) wrapTransport(c net.Conn) net.Conn {
	if k.mimic {
		c = newPadConn(c, k.cfg.PadMin, k.cfg.PadMax, k.cfg.DelayMinMs, k.cfg.DelayMaxMs, k.cfg.BurstPct)
	}
	if k.quantum {
		c = newQuantumConn(c, k.cfg.QuantumSize, k.cfg.QuantumFlushMs)
	}
	return c
}

func (k *carrier) dialBase(ctx context.Context) (net.Conn, error) {
	if k.masque() {
		return k.dialMasque(ctx)
	}
	if k.mimic {
		c, err := k.dialer().DialContext(ctx, "tcp", k.cfg.Peer)
		if err != nil {
			return nil, err
		}
		if k.secure {
			t := tls.Client(c, k.tlsClient)
			if err := t.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			c = t
		}
		mc, err := mimicDial(ctx, c, k.cfg.MimicDomain, k.cfg.MimicPath, k.cfg.MimicCookie)
		if err != nil {
			c.Close()
			return nil, err
		}
		return k.wrapTransport(mc), nil
	}
	if k.quantum {
		c, err := k.dialer().DialContext(ctx, "tcp", k.cfg.Peer)
		if err != nil {
			return nil, err
		}
		t := tls.Client(c, k.tlsClient)
		if err := t.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return k.wrapTransport(t), nil
	}
	if !k.ws {
		return k.dialer().DialContext(ctx, "tcp", k.cfg.Peer)
	}
	scheme := "ws"
	if k.secure {
		scheme = "wss"
	}
	target := k.cfg.CDN
	if target == "" {
		path := k.cfg.WSPath
		if path == "" {
			path = "/"
		}
		target = scheme + "://" + k.cfg.Peer + path
	}
	dctx, cancel := context.WithTimeout(ctx, dialWait)
	defer cancel()
	wc, _, err := websocket.Dial(dctx, target, &websocket.DialOptions{
		HTTPClient: k.httpClient, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, err
	}
	wc.SetReadLimit(1 << 24)
	c := websocket.NetConn(context.Background(), wc, websocket.MessageBinary)
	if k.cfg.Transport == "ssh-ws" {
		return k.sshStream(c)
	}
	return c, nil
}

// open returns one stream to the peer: a fresh connection, or a smux stream on a pooled session.
func (k *carrier) open(ctx context.Context) (net.Conn, error) {
	if !k.mux {
		return k.dialBase(ctx)
	}
	pool := k.cfg.Pool
	if pool <= 0 {
		pool = 16
	}
	for try := 0; try < 3; try++ {
		k.mu.Lock()
		live := k.sess[:0]
		for _, s := range k.sess {
			if !s.IsClosed() {
				live = append(live, s)
			}
		}
		k.sess = live
		needDial := len(k.sess) < pool
		var picked *smux.Session
		if !needDial {
			k.rr++
			picked = k.sess[k.rr%len(k.sess)]
		}
		k.mu.Unlock()
		if needDial {
			// ponytail: dial outside lock so parallel streams don't serialize on TLS/WS handshakes
			c, err := k.dialBase(ctx)
			if err == nil {
				s, serr := smux.Client(c, smuxConfig())
				if serr == nil {
					k.mu.Lock()
					if len(k.sess) < pool {
						k.sess = append(k.sess, s)
						picked = s
					} else {
						k.rr++
						picked = k.sess[k.rr%len(k.sess)]
						s.Close()
					}
					k.mu.Unlock()
				} else {
					c.Close()
					err = serr
				}
			}
			if picked == nil {
				k.mu.Lock()
				if len(k.sess) > 0 {
					k.rr++
					picked = k.sess[k.rr%len(k.sess)]
				}
				k.mu.Unlock()
				if picked == nil {
					return nil, err
				}
			}
		}
		if st, err := picked.OpenStream(); err == nil {
			return st, nil
		}
		picked.Close()
	}
	return nil, errors.New("cannot open mux stream")
}

// servePeers accepts carrier connections and hands every authenticated-stream candidate to onPeer.
func (n *node) servePeers(l net.Listener) {
	k := n.car
	l = tunedListener{Listener: l, period: k.keepalive(), raw: k.raw && k.cfg.Congestion == ""}
	if k.tlsServer != nil {
		l = tls.NewListener(l, k.tlsServer)
	}
	handle := n.onPeer
	if k.mux {
		handle = func(c net.Conn) {
			if k.mimic {
				mc, err := mimicServe(c, k.cfg.MimicPath)
				if err != nil {
					c.Close()
					return
				}
				c = mc
			}
			c = k.wrapTransport(c)
			s, err := smux.Server(c, smuxConfig())
			if err != nil {
				c.Close()
				return
			}
			n.track(s)
			if n.ctx.Err() != nil {
				s.Close()
				return
			}
			defer s.Close()
			for {
				st, err := s.AcceptStream()
				if err != nil {
					return
				}
				n.wg.Add(1)
				go func() { defer n.wg.Done(); n.onPeer(st) }()
			}
		}
	}
	if !k.ws {
		n.serve(l, handle)
		return
	}
	srv := &http.Server{ReadHeaderTimeout: dialWait, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k.cfg.WSPath != "" && (r.URL.EscapedPath() != k.cfg.WSPath || r.URL.RawQuery != "") {
			http.NotFound(w, r)
			return
		}
		wc, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		wc.SetReadLimit(1 << 24)
		nc := &notifyConn{Conn: websocket.NetConn(n.ctx, wc, websocket.MessageBinary), done: make(chan struct{})}
		if k.cfg.Transport == "ssh-ws" {
			c, err := k.sshStream(nc)
			if err != nil {
				return
			}
			handle(c)
		} else {
			handle(nc)
		}
		select {
		case <-nc.done:
		case <-n.ctx.Done():
		}
	})}
	n.track(srv)
	n.wg.Add(1)
	go func() { defer n.wg.Done(); srv.Serve(l) }()
}
