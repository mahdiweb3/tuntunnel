package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSplitXHTTPAsymmetricAndAntiProbe(t *testing.T) {
	const xPath = "/s/a1b2c3d4e5f67890"
	var uploadBytes, downloadBytes atomic.Int64

	// Local Xray XHTTP mock backend on Foreign (127.0.0.1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			uploadBytes.Add(n)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("up-ok"))
			return
		}
		payload := bytes.Repeat([]byte("D"), 128*1024)
		downloadBytes.Add(int64(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer backend.Close()

	// Foreign node: upload listener (from Iran) + public direct download listener
	exitBound, _ := startCore(t, config{
		Mode:           "split-xhttp-exit",
		Listen:         "127.0.0.1:0",
		DownloadListen: "127.0.0.1:0",
		XHTTPPath:      xPath,
		LocalTarget:    backend.URL,
		MaxStreams:     32,
	})
	// Iran node: forwards only upload path to Foreign upload listener
	iranBound, _ := startCore(t, config{
		Mode:         "split-xhttp-iran",
		Listen:       "127.0.0.1:0",
		XHTTPPath:    xPath,
		UploadTarget: "http://" + exitBound.Peer,
		MaxStreams:   32,
		RotateMinSec: 1,
		RotateMaxSec: 2,
	})

	// 1. Upload via Iran -> Foreign -> Backend
	upData := bytes.Repeat([]byte("U"), 16*1024)
	resp, err := http.Post("http://"+iranBound.Entries[0]+xPath+"/up", "application/octet-stream", bytes.NewReader(upData))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "up-ok" || uploadBytes.Load() != int64(len(upData)) {
		t.Fatalf("upload failed: status=%d body=%q bytes=%d", resp.StatusCode, body, uploadBytes.Load())
	}

	// 2. Download directly from Foreign (zero download traffic through Iran)
	dresp, err := http.Get("http://" + exitBound.Entries[0] + xPath + "/down")
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	dbody, _ := io.ReadAll(dresp.Body)
	dresp.Body.Close()
	if dresp.StatusCode != 200 || len(dbody) != 128*1024 || downloadBytes.Load() != 128*1024 {
		t.Fatalf("download failed: status=%d len=%d", dresp.StatusCode, len(dbody))
	}

	// 3. Anti-DPI active probe on both Iran and Foreign
	for _, host := range []string{iranBound.Entries[0], exitBound.Entries[0]} {
		for _, probePath := range []string{"/", "/admin", "/robots.txt"} {
			presp, err := http.Get("http://" + host + probePath)
			if err != nil {
				t.Fatalf("probe %s%s: %v", host, probePath, err)
			}
			presp.Body.Close()
			if presp.StatusCode != http.StatusNotFound {
				t.Fatalf("probe %s%s: want 404 got %d", host, probePath, presp.StatusCode)
			}
			if presp.Header.Get("Server") != "" || presp.Header.Get("X-Powered-By") != "" {
				t.Fatalf("probe leaked headers: %v", presp.Header)
			}
		}
	}
}
