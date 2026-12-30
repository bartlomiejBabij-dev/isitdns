// Package neterr sorts network errors into the few kinds that matter for a
// diagnosis, the same way on every operating system.
package neterr

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
)

// Kind says how a connection failed. The zero value means it did not.
type Kind string

// The kinds of failure.
const (
	None     Kind = ""
	Refused  Kind = "refused"  // the machine is there, the port is closed
	TimedOut Kind = "timeout"  // silence
	NoRoute  Kind = "no-route" // no way to get there
	Reset    Kind = "reset"    // cut off in the middle
	Closed   Kind = "closed"   // the other side hung up politely
	Denied   Kind = "denied"   // this machine does not allow it
	Other    Kind = "error"
)

// Of returns the kind of err.
func Of(err error) Kind {
	if err == nil {
		return None
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if k := ofErrno(errno); k != None {
			return k
		}
	}
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return TimedOut
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		return Closed
	}
	return Other
}
