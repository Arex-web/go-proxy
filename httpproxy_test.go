package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOutboundHTTPTransportReusesConnections(t *testing.T) {
	remoteAddrs := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteAddrs <- r.RemoteAddr
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	cfg := &Config{}
	defer cfg.outboundHTTPTransport().CloseIdleConnections()
	client := &http.Client{Transport: cfg.outboundHTTPTransport()}

	for range 2 {
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatalf("GET %s: %v", server.URL, err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatalf("read response body: %v", err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("close response body: %v", err)
		}
	}

	first, second := <-remoteAddrs, <-remoteAddrs
	if first != second {
		t.Fatalf("requests used different connections: %q and %q", first, second)
	}
}
