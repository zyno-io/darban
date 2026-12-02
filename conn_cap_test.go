package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Open streams must not starve other requests to the same backend: each SSE
// stream or WebSocket holds a backend connection for as long as it is open.
func TestOpenStreamsDoNotBlockOtherRequests(t *testing.T) {
	release := make(chan struct{})
	var opened sync.WaitGroup
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			opened.Done()
			<-release
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	defer close(release)

	transport := newTransport(nil)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	const streams = 80 // more than MaxIdleConnsPerHost and the former 64-connection cap
	opened.Add(streams)
	for i := 0; i < streams; i++ {
		go func() {
			resp, err := client.Get(backend.URL + "/stream")
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
		}()
	}
	waited := make(chan struct{})
	go func() { opened.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("streams did not all open: the transport is capping connections per backend")
	}

	client.Timeout = 2 * time.Second
	resp, err := client.Get(backend.URL + "/ok")
	if err != nil {
		t.Fatalf("request behind %d open streams: %v", streams, err)
	}
	resp.Body.Close()
}
