package neterr

import "syscall"

// Winsock has its own numbers, and the syscall package invents others for the
// Unix names. Both turn up.
func ofErrno(e syscall.Errno) Kind {
	switch e {
	case 10061, syscall.ECONNREFUSED:
		return Refused
	case 10060, syscall.ETIMEDOUT:
		return TimedOut
	case 10047, 10049, 10050, 10051, 10064, 10065, // family or address not available, network or host down
		syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH, syscall.EHOSTUNREACH:
		return NoRoute
	case 10053, 10054, 10058, syscall.ECONNRESET, syscall.EPIPE:
		return Reset
	case 10013, syscall.EACCES, syscall.EPERM:
		return Denied
	}
	return None
}
