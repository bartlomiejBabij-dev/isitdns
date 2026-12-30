package tests

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
)

// TestKinds provokes real errors, because every operating system words and
// numbers them differently.
func TestKinds(t *testing.T) {
	for _, c := range []struct {
		want    neterr.Kind
		provoke func(t *testing.T) error
	}{
		{neterr.None, func(t *testing.T) error { return nil }},
		{neterr.Refused, func(t *testing.T) error {
			l := listen(t)
			l.Close()
			_, err := net.Dial("tcp", l.Addr().String())
			return err
		}},
		{neterr.TimedOut, func(t *testing.T) error {
			conn, _ := pair(t)
			conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			return read(conn)
		}},
		{neterr.TimedOut, func(t *testing.T) error {
			ctx, cancel := context.WithTimeout(context.Background(), 0)
			defer cancel()
			_, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:1")
			return err
		}},
		{neterr.Closed, func(t *testing.T) error {
			conn, other := pair(t)
			other.Close()
			return read(conn)
		}},
		{neterr.Reset, func(t *testing.T) error {
			conn, other := pair(t)
			other.(*net.TCPConn).SetLinger(0)
			other.Close()
			return read(conn)
		}},
		{neterr.NoRoute, func(t *testing.T) error { return syscall.EHOSTUNREACH }},
		{neterr.NoRoute, func(t *testing.T) error { return syscall.ENETUNREACH }},
		{neterr.Denied, func(t *testing.T) error { return syscall.EACCES }},
		{neterr.Other, func(t *testing.T) error { return errors.New("something else") }},
	} {
		err := c.provoke(t)
		if got := neterr.Of(err); got != c.want {
			t.Errorf("%v: got %q, want %q", err, got, c.want)
		}
		if err != nil {
			if got := neterr.Of(fmt.Errorf("wrapped: %w", err)); got != c.want {
				t.Errorf("wrapped %v: got %q, want %q", err, got, c.want)
			}
		}
	}
}

func listen(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// pair returns both ends of a connection.
func pair(t *testing.T) (near, far net.Conn) {
	l := listen(t)
	near, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	far, err = l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { near.Close(); far.Close() })
	return near, far
}

func read(conn net.Conn) error {
	_, err := conn.Read(make([]byte, 1))
	return err
}
