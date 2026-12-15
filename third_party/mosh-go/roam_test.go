package mosh

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// GateShell patch (PATCHES.md #1): the server must not move its client address
// for a datagram that fails authentication, but must still roam on a valid one.
func TestServerRoamsOnlyOnAuthenticatedDatagram(t *testing.T) {
	srv, err := NewServer("/bin/sh", 0, 0)
	if err != nil {
		t.Skipf("cannot bind UDP: %v", err)
	}
	defer srv.conn.Close()

	out := make(chan UserInstruction, 16)
	go srv.recvUDP(out)
	defer close(srv.done)

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srv.port}
	clientAddr := func() *net.UDPAddr {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.clientAddr
	}

	attacker, err := net.DialUDP("udp", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	junk := make([]byte, 64)
	rand.Read(junk)
	junk[0] &^= 0x80 // direction bit "to server", so only decryption can reject it
	if _, err := attacker.Write(junk); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if a := clientAddr(); a != nil {
		t.Fatalf("unauthenticated datagram set clientAddr to %v", a)
	}

	ocb, err := NewOCB(srv.key)
	if err != nil {
		t.Fatal(err)
	}
	client := NewTransport(ocb, false)
	client.SetPending([]byte("x"))
	legit, err := net.DialUDP("udp", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer legit.Close()
	for _, dg := range client.Tick() {
		if _, err := legit.Write(dg); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for clientAddr() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := clientAddr()
	if got == nil || !bytes.Equal(got.IP.To4(), net.IPv4(127, 0, 0, 1).To4()) ||
		got.Port != legit.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("clientAddr = %v, want %v", got, legit.LocalAddr())
	}

	// A later junk packet from the attacker must not steal the session back.
	if _, err := attacker.Write(junk); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if a := clientAddr(); a.Port != got.Port {
		t.Fatalf("junk datagram moved clientAddr to %v", a)
	}
}
