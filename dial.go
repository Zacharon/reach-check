package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Layer 5: a real connection attempt from the client side.

// Windows reports these Winsock codes instead of the POSIX errno values.
const (
	wsaETimedOut    = syscall.Errno(10060)
	wsaEConnRefused = syscall.Errno(10061)
)

// dialTCP makes one TCP connection attempt and closes it at once. Nothing is
// sent over the connection.
func dialTCP(addr string, timeout time.Duration) Dial {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	d := Dial{Target: addr, ElapsedMS: time.Since(start).Milliseconds()}
	if err == nil {
		if ap, perr := netip.ParseAddrPort(conn.LocalAddr().String()); perr == nil {
			d.LocalAddr = ap.Addr().Unmap().String()
		}
		conn.Close()
		d.State = DialConnected
		d.Summary = fmt.Sprintf("Connected to %s in %d ms.", addr, d.ElapsedMS)
		return d
	}
	d.State = classifyDialError(err)
	d.LocalAddr = sourceFor(addr)
	switch d.State {
	case DialRefused:
		d.Summary = fmt.Sprintf("Connection to %s was refused after %d ms.", addr, d.ElapsedMS)
	case DialTimeout:
		d.Summary = fmt.Sprintf("Connection to %s got no answer within %s.", addr, timeout)
	default:
		d.Summary = fmt.Sprintf("The connection attempt to %s failed in a way that says nothing about the port: %v", addr, err)
	}
	return d
}

// classifyDialError sorts a dial failure into refused, timeout, or error.
// Refused and timeout are both "the port could not be reached". Anything else
// (no route, name lookup failure) is not evidence about the port.
func classifyDialError(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ECONNREFUSED, wsaEConnRefused:
			return DialRefused
		case syscall.ETIMEDOUT, wsaETimedOut:
			return DialTimeout
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return DialTimeout
	}
	return DialError
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10") // the range Tailscale assigns IPv4 addresses from

// sourceFor asks the operating system which source address it would use to reach
// addr, or returns "" when it does not say. Connecting a UDP socket only consults
// the routing table; no packet is sent.
func sourceFor(addr string) string {
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	ap, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().String()
}

// localTailscaleAddr finds this machine's own Tailscale IPv4 address: the one it
// would reach Tailscale's own service address from.
func localTailscaleAddr() (netip.Addr, bool) {
	a, err := netip.ParseAddr(sourceFor("100.100.100.100:53"))
	if err != nil || !cgnat.Contains(a) {
		return netip.Addr{}, false
	}
	return a, true
}
