package main

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestIsWGHandshakeInit(t *testing.T) {
	good := make([]byte, 148)
	good[0] = 1
	if !isWGHandshakeInit(good) {
		t.Fatal("expected valid WG handshake init")
	}
	bad := make([]byte, 100)
	bad[0] = 1
	if isWGHandshakeInit(bad) {
		t.Fatal("expected short packet to be false")
	}
}

func TestRelayRoundTrip(t *testing.T) {
	// Start mock echo UDP server
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Echo only WG-like payload
			if bytes.Equal(buf[:n], []byte("PING_WG")) {
				_, _ = srv.WriteToUDP([]byte("PONG_WG"), addr)
			}
		}
	}()

	// Pick a free local port for relay
	probe, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	listenAddr := probe.LocalAddr().String()
	_ = probe.Close()

	go func() {
		_ = runRelay(listenAddr, srv.LocalAddr().String(), 3)
	}()
	time.Sleep(100 * time.Millisecond)

	cli, err := net.DialUDP("udp4", nil, mustResolve(t, listenAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))

	if _, err := cli.Write([]byte("PING_WG")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 64)
	n, err := cli.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp[:n]) != "PONG_WG" {
		t.Fatalf("unexpected echo: %q", string(resp[:n]))
	}
}

func mustResolve(t *testing.T, addr string) *net.UDPAddr {
	t.Helper()
	u, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
