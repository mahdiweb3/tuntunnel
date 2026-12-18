package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type bytePool struct{ pool sync.Pool }

func newBytePool() *bytePool {
	return &bytePool{pool: sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}}
}

func (p *bytePool) Get() []byte  { return *(p.pool.Get().(*[]byte)) }
func (p *bytePool) Put(b []byte) { p.pool.Put(&b) }

type rotatingRoundTripper struct {
	cur atomic.Pointer[http.Transport]
}

func newSplitTransport(isHTTPS bool, tlsCfg *tls.Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   dialWait,
		KeepAlive: 30 * time.Second,
		Control:   nil,
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
			}
			return c, err
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	if !isHTTPS {
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
		tr.Protocols = &protos
	}
	return tr
}

func (rt *rotatingRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return rt.cur.Load().RoundTrip(r)
}

func (rt *rotatingRoundTripper) startRotation(ctx context.Context, minSec, maxSec int, makeTr func() *http.Transport) {
	if minSec <= 0 {
		minSec = 90
	}
	if maxSec < minSec {
		maxSec = minSec + 60
	}
	go func() {
		for {
			span := maxSec - minSec
			wait := time.Duration(minSec) * time.Second
			if span > 0 {
				wait += time.Duration(rand.IntN(span+1)) * time.Second
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				old := rt.cur.Swap(makeTr())
				if old != nil {
					old.CloseIdleConnections()
				}
			}
		}
	}()
}

func validateSplitXHTTP(c config) error {
	if !strings.HasPrefix(c.XHTTPPath, "/") || len(c.XHTTPPath) < 4 {
		return errors.New("xhttp_path must start with '/' and be at least 4 chars")
	}
	if c.Mode == "split-xhttp-iran" {
		if c.Listen == "" {
			return errors.New("split-xhttp-iran requires listen")
		}
		if _, err := url.ParseRequestURI(c.UploadTarget); err != nil {
			return fmt.Errorf("invalid upload_target: %v", err)
		}
		return nil
	}
	if c.Listen == "" && c.DownloadListen == "" {
		return errors.New("split-xhttp-exit requires listen or download_listen")
	}
	if _, err := url.ParseRequestURI(c.LocalTarget); err != nil {
		return fmt.Errorf("invalid local_target: %v", err)
	}
	return nil
}

func splitClientTLS(pin, host string) (*tls.Config, error) {
	if pin == "" {
		return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: host, NextProtos: []string{"h2", "http/1.1"}}, nil
	}
	want, err := hex.DecodeString(strings.TrimSpace(pin))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("invalid TLS pin")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         host,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing peer certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if string(sum[:]) != string(want) {
				return errors.New("TLS certificate pin mismatch")
			}
			return nil
		},
	}, nil
}

func newSplitHandler(ctx context.Context, pathPrefix, targetURL string, maxStreams, rotMin, rotMax int, pin string) (http.Handler, func(), error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, nil, err
	}
	isHTTPS := u.Scheme == "https"
	var tlsCfg *tls.Config
	if isHTTPS {
		tlsCfg, err = splitClientTLS(pin, u.Hostname())
		if err != nil {
			return nil, nil, err
		}
	}
	makeTr := func() *http.Transport { return newSplitTransport(isHTTPS, tlsCfg) }
	rt := &rotatingRoundTripper{}
	rt.cur.Store(makeTr())
	rt.startRotation(ctx, rotMin, rotMax, makeTr)

	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = rt
	proxy.FlushInterval = -1
	proxy.BufferPool = newBytePool()
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html><body>502 Bad Gateway</body></html>"))
	}

	if maxStreams <= 0 {
		maxStreams = 512
	}
	sem := make(chan struct{}, maxStreams)

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Anti-DPI probe filter: non-matching paths return a clean generic 404 with zero custom headers.
		if !strings.HasPrefix(r.URL.Path, pathPrefix) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<html><body>404 Not Found</body></html>"))
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	cleanup := func() {
		if tr := rt.cur.Load(); tr != nil {
			tr.CloseIdleConnections()
		}
	}
	return h, cleanup, nil
}

func startHTTPServer(ctx context.Context, addr, certFile, keyFile string, h http.Handler) (string, *http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	if certFile == "" || keyFile == "" {
		protos.SetUnencryptedHTTP2(true)
	}
	srv := &http.Server{
		Handler:           h,
		Protocols:         &protos,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			ln.Close()
			return "", nil, err
		}
		srv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
		}
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	return ln.Addr().String(), srv, nil
}

func runSplitXHTTP(ctx context.Context, cfg config, ready chan<- bound) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	target := cfg.UploadTarget
	if cfg.Mode == "split-xhttp-exit" {
		target = cfg.LocalTarget
	}
	h, cleanup, err := newSplitHandler(ctx, cfg.XHTTPPath, target, cfg.MaxStreams, cfg.RotateMinSec, cfg.RotateMaxSec, cfg.Pin)
	if err != nil {
		return err
	}
	defer cleanup()
	if cfg.Mode == "split-xhttp-exit" && len(cfg.Token) == 32 {
		proxy := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != cfg.XHTTPPath+"/.well-known/tt-check" {
				proxy.ServeHTTP(w, r)
				return
			}
			msg, err := hex.DecodeString(r.Header.Get("X-TT-Check"))
			if err != nil || len(msg) != 48 || !hmac.Equal(msg[16:], mac(cfg.Token, msg[:16], 'q', 0)) {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(mac(cfg.Token, msg[:16], 'r', 0))
		})
	}

	var b bound
	if cfg.Mode == "split-xhttp-iran" {
		addr, _, err := startHTTPServer(ctx, cfg.Listen, cfg.Cert, cfg.Key, h)
		if err != nil {
			return err
		}
		b.Entries = append(b.Entries, addr)
	} else {
		if cfg.Listen != "" {
			// Upload stream from Iran arrives over Reality/carrier (plain loopback/internal h2c).
			addr, _, err := startHTTPServer(ctx, cfg.Listen, "", "", h)
			if err != nil {
				return err
			}
			b.Peer = addr
		}
		if cfg.DownloadListen != "" {
			addr, _, err := startHTTPServer(ctx, cfg.DownloadListen, cfg.Cert, cfg.Key, h)
			if err != nil {
				return err
			}
			b.Entries = append(b.Entries, addr)
		}
	}
	if ready != nil {
		ready <- b
	}
	<-ctx.Done()
	return nil
}
