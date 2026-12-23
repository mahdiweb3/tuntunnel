package main

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	ip "github.com/quic-go/connect-ip-go"
	udp "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	kcp "github.com/xtaci/kcp-go/v5"
	uri "github.com/yosida95/uritemplate/v3"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

type sshPipe struct {
	net.Conn
	ch ssh.Channel
}

func (p sshPipe) Read(b []byte) (int, error)  { return p.ch.Read(b) }
func (p sshPipe) Write(b []byte) (int, error) { return p.ch.Write(b) }
func (p sshPipe) Close() error                { p.ch.Close(); return p.Conn.Close() }
func (k *carrier) sshStream(c net.Conn) (out net.Conn, err error) {
	defer func() {
		if out == nil {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(dialWait))
	pass := base64.StdEncoding.EncodeToString(k.cfg.Token)
	var ch ssh.Channel
	var req <-chan *ssh.Request
	if k.cfg.Connect {
		b, e := os.ReadFile(k.cfg.Cert)
		if e != nil {
			return nil, e
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("missing SSH certificate")
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, e
		}
		pub, e := ssh.NewPublicKey(cert.PublicKey)
		if e != nil {
			return nil, e
		}
		cc, channels, requests, e := ssh.NewClientConn(c, k.cfg.Peer, &ssh.ClientConfig{User: "bridge", HostKeyCallback: ssh.FixedHostKey(pub), Auth: []ssh.AuthMethod{ssh.Password(pass)}})
		if e != nil {
			return nil, e
		}
		client := ssh.NewClient(cc, channels, requests)
		ch, req, err = client.OpenChannel("tuntunnel", nil)
	} else {
		signer, e := ssh.NewSignerFromKey(k.tlsServer.Certificates[0].PrivateKey)
		if e != nil {
			return nil, e
		}
		cfg := &ssh.ServerConfig{MaxAuthTries: 1, PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() != "bridge" || subtle.ConstantTimeCompare(p, []byte(pass)) != 1 {
				return nil, errors.New("denied")
			}
			return nil, nil
		}}
		cfg.AddHostKey(signer)
		_, channels, requests, e := ssh.NewServerConn(c, cfg)
		if e != nil {
			return nil, e
		}
		go ssh.DiscardRequests(requests)
		x, ok := <-channels
		if !ok || x.ChannelType() != "tuntunnel" {
			return nil, errors.New("invalid channel")
		}
		ch, req, err = x.Accept()
	}
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(req)
	c.SetDeadline(time.Time{})
	return sshPipe{c, ch}, nil
}
func (k *carrier) masque() bool {
	return k.cfg.Transport == "masque-ip" || k.cfg.Transport == "masque-udp"
}
func (k *carrier) template(host string) (*uri.Template, error) {
	path := "/.well-known/masque/udp/{target_host}/{target_port}/"
	if k.cfg.Transport == "masque-ip" {
		path = "/.well-known/masque/ip/*/*/"
	}
	return uri.New("https://" + host + path)
}
func (k *carrier) auth() string { return "Bearer " + base64.RawURLEncoding.EncodeToString(k.cfg.Token) }

// One private datagram flow per CONNECT. No host routes or public forwarding.
type packets struct {
	ctx         context.Context
	stream      *http3.Stream
	tunnel      *ip.Conn
	local, peer *net.UDPAddr
}

func (p *packets) LocalAddr() net.Addr              { return p.local }
func (p *packets) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (p *packets) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (p *packets) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
func (p *packets) Close() error {
	if p.tunnel != nil {
		return p.tunnel.Close()
	}
	return p.stream.Close()
}
func (p *packets) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		if p.tunnel == nil {
			d, e := p.stream.ReceiveDatagram(p.ctx)
			if e != nil {
				return 0, nil, e
			}
			if len(d) > 1 && d[0] == 0 {
				return copy(b, d[1:]), p.peer, nil
			}
			continue
		}
		var v [1600]byte
		n, e := p.tunnel.ReadPacket(v[:])
		if e != nil {
			return 0, nil, e
		}
		if n > 28 && v[0] == 0x45 && v[9] == 17 && binary.BigEndian.Uint16(v[6:])&0x3fff == 0 && net.IP(v[12:16]).Equal(p.peer.IP) && net.IP(v[16:20]).Equal(p.local.IP) && binary.BigEndian.Uint16(v[20:]) == 443 && binary.BigEndian.Uint16(v[22:]) == 443 && int(binary.BigEndian.Uint16(v[24:])) == n-20 {
			return copy(b, v[28:n]), p.peer, nil
		}
	}
}
func (p *packets) WriteTo(b []byte, _ net.Addr) (int, error) {
	var e error
	if p.tunnel == nil {
		e = p.stream.SendDatagram(append([]byte{0}, b...))
	} else {
		d := make([]byte, 28+len(b))
		d[0] = 0x45
		d[8] = 64
		d[9] = 17
		put := binary.BigEndian.PutUint16
		put(d[2:], uint16(len(d)))
		copy(d[12:], p.local.IP.To4())
		copy(d[16:], p.peer.IP.To4())
		put(d[20:], 443)
		put(d[22:], 443)
		put(d[24:], uint16(len(b)+8))
		copy(d[28:], b)
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(d[i:]))
		}
		for sum > 65535 {
			sum = (sum >> 16) + (sum & 65535)
		}
		put(d[10:], ^uint16(sum))
		var icmp []byte
		icmp, e = p.tunnel.WritePacket(d)
		if len(icmp) > 0 {
			return 0, io.ErrShortWrite
		}
	}
	if e != nil {
		return 0, e
	}
	return len(b), nil
}
func packetPair(client bool) *packets {
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}
	if client {
		a, b = b, a
	}
	return &packets{local: a, peer: b}
}
func reliable(pc net.PacketConn, peer net.Addr) (net.Conn, error) {
	// Each HTTP request owns a separate PacketConn, so the conversation ID is local.
	s, e := kcp.NewConn4(1, peer, nil, 0, 0, true, pc)
	if e != nil {
		pc.Close()
		return nil, e
	}
	s.SetMtu(1100)
	s.SetWindowSize(256, 256)
	s.SetNoDelay(1, 10, 2, 0)
	s.SetStreamMode(true)
	return s, nil
}
func (k *carrier) dialMasque(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialWait)
	defer cancel()
	t, e := k.template(k.cfg.Peer)
	if e != nil {
		return nil, e
	}
	q := &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second}
	if k.cfg.Transport == "masque-udp" {
		r, e := udp.NewRequest(ctx, t, "192.0.2.1:443")
		if e != nil {
			return nil, e
		}
		r.Header().Set("Authorization", k.auth())
		c, _, e := (&udp.Transport{TLSClientConfig: k.tlsClient, QUICConfig: q}).Dial(r)
		if e != nil {
			return nil, e
		}
		return reliable(c, c.RemoteAddr())
	}
	r, e := ip.NewRequest(ctx, t)
	if e != nil {
		return nil, e
	}
	r.Header().Set("Authorization", k.auth())
	c, _, e := (&ip.Transport{TLSClientConfig: k.tlsClient, QUICConfig: q}).Dial(r)
	if e != nil {
		return nil, e
	}
	p := packetPair(true)
	p.tunnel = c
	if _, e = c.ReceiveAddressAssignment(ctx); e == nil {
		_, e = c.Routes(ctx)
	}
	if e != nil {
		c.Close()
		return nil, e
	}
	return reliable(p, p.peer)
}
func (n *node) serveMasque() (string, error) {
	pc, e := net.ListenPacket("udp", n.cfg.Listen)
	if e != nil {
		return "", e
	}
	s := &http3.Server{TLSConfig: n.car.tlsServer, EnableDatagrams: true, Handler: http.HandlerFunc(n.connectDatagrams)}
	n.track(pc)
	n.track(s)
	n.wg.Add(1)
	go func() { defer n.wg.Done(); s.Serve(pc) }()
	return pc.LocalAddr().String(), nil
}
func (n *node) connectDatagrams(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(n.car.auth())) != 1 {
		http.NotFound(w, r)
		return
	}
	t, e := n.car.template(r.Host)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	p := packetPair(false)
	p.ctx = r.Context()
	if n.cfg.Transport == "masque-udp" {
		req, e := udp.ParseProxyRequest(r, t)
		if e != nil || req.Target != "192.0.2.1:443" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set(http3.CapsuleProtocolHeader, "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		p.stream = w.(http3.HTTPStreamer).HTTPStream()
		go io.Copy(io.Discard, p.stream)
	} else {
		req, e := ip.ParseProxyRequest(r, t)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		c, e := (&ip.Proxy{}).Proxy(w, req)
		if e != nil {
			return
		}
		p.tunnel = c
		a := netip.MustParseAddr("192.0.2.1")
		if c.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}) != nil || c.AdvertiseRoute([]ip.IPRoute{{StartIP: a, EndIP: a, IPProtocol: 17}}) != nil {
			c.Close()
			return
		}
	}
	c, e := reliable(p, p.peer)
	if e != nil {
		return
	}
	nc := &notifyConn{Conn: c, done: make(chan struct{})}
	defer nc.Close()
	go n.onPeer(nc)
	select {
	case <-nc.done:
	case <-n.ctx.Done():
	case <-r.Context().Done():
	}
}
