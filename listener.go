package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Layer 1: is anything listening on the port, and on which address?
//
// Source: `ss -H -l -n -p -t` (or -u). One socket per line:
//
//	LISTEN 0 4096 127.0.0.1:631        0.0.0.0:*
//	LISTEN 0 511  100.64.0.1:3001      0.0.0.0:*  users:(("node",pid=1,fd=2))
//	LISTEN 0 4096 [fd7a::1]%tailscale0:443 [::]:*
//	LISTEN 0 4096 *:8096               *:*
//
// "0.0.0.0" is every IPv4 address, "[::]" every IPv6 address, and "*" both.
// A "%name" suffix means the socket is bound to that one interface.

// bind is one listening socket.
type bind struct {
	Raw     string     // local address as ss printed it
	Addr    netip.Addr // the specific address, or the zero Addr for a wildcard
	AnyV4   bool       // accepts on every IPv4 address
	AnyV6   bool       // accepts on every IPv6 address
	Iface   string     // interface the socket is bound to, e.g. "tailscale0", or ""
	Port    int
	Process string // owning process name, when ss was allowed to show it
}

// onIface reports whether the socket accepts traffic arriving on iface. A
// socket bound to another interface does not, whatever its address says.
func (b bind) onIface(iface string) bool { return b.Iface == "" || b.Iface == iface }

// covers reports whether a connection to ip arriving on iface would reach
// this socket.
func (b bind) covers(ip netip.Addr, iface string) bool {
	if !b.onIface(iface) {
		return false
	}
	if ip.Is4() && b.AnyV4 || ip.Is6() && b.AnyV6 {
		return true
	}
	return b.Addr.IsValid() && b.Addr == ip
}

// wildcardFor reports whether the socket accepts on every address of the
// family in question, on iface.
func (b bind) wildcardFor(v6 bool, iface string) bool {
	return b.onIface(iface) && (v6 && b.AnyV6 || !v6 && b.AnyV4)
}

func (b bind) loopback() bool { return b.Addr.IsValid() && b.Addr.IsLoopback() }

var (
	ssProcess = regexp.MustCompile(`users:\(\("([^"]+)"`)
	ssNumber  = regexp.MustCompile(`^\d+$`)
)

// parseSS reads `ss -H -l -n` output for one protocol ("tcp" or "udp"). Any
// line it does not fully recognise is an error: a socket that cannot be parsed
// might be the one being asked about. That includes a line for the other
// protocol, which would mean the listing is not the one that was asked for.
func parseSS(out, proto string) ([]bind, error) {
	wantState := "LISTEN"
	if proto == "udp" {
		wantState = "UNCONN" // how ss shows a bound UDP socket
	}
	var binds []bind
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "tcp" || f[0] == "udp") {
			if f[0] != proto {
				return nil, fmt.Errorf("ss line %q is for %s, not %s", line, f[0], proto)
			}
			f = f[1:] // a Netid column, printed by some invocations
		}
		// State, Recv-Q, Send-Q, Local Address:Port, Peer Address:Port.
		if len(f) < 5 || f[0] != wantState ||
			!ssNumber.MatchString(f[1]) || !ssNumber.MatchString(f[2]) || !wildcardPeer(f[4]) {
			return nil, fmt.Errorf("unrecognised ss line %q", line)
		}
		b, err := parseBind(f[3])
		if err != nil {
			return nil, fmt.Errorf("unrecognised ss line %q: %v", line, err)
		}
		if m := ssProcess.FindStringSubmatch(line); m != nil {
			b.Process = m[1]
		}
		binds = append(binds, b)
	}
	return binds, nil
}

// wildcardPeer reports whether s is the peer column of a socket that is not
// connected to anyone: "0.0.0.0:*", "[::]:*" or "*:*", with an optional
// "%interface".
func wildcardPeer(s string) bool {
	host, ok := strings.CutSuffix(s, ":*")
	if !ok {
		return false
	}
	if j := strings.LastIndex(host, "%"); j >= 0 {
		if !validIface(host[j+1:]) {
			return false
		}
		host = host[:j]
	}
	switch host {
	case "*", "0.0.0.0", "[::]", "::":
		return true
	}
	return false
}

// parseBind reads one "address:port" as ss prints it.
func parseBind(s string) (bind, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return bind{}, fmt.Errorf("no port in %q", s)
	}
	host := s[:i]
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return bind{}, fmt.Errorf("bad port in %q", s)
	}
	b := bind{Raw: s, Port: port}

	// The interface is written after the address ("127.0.0.53%lo",
	// "[fd7a::1]%tailscale0") or inside the brackets ("[fe80::1%eth0]").
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if j := strings.LastIndex(host, "%"); j >= 0 {
		b.Iface = host[j+1:]
		host = strings.TrimSuffix(host[:j], "]")
		if b.Iface == "" {
			return bind{}, fmt.Errorf("empty interface in %q", s)
		}
	}

	switch host {
	case "*":
		b.AnyV4, b.AnyV6 = true, true
	case "0.0.0.0":
		b.AnyV4 = true
	case "::":
		b.AnyV6 = true
	default:
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return bind{}, fmt.Errorf("bad address in %q", s)
		}
		b.Addr = addr.Unmap()
	}
	return b, nil
}

// describe says where a socket listens, in words.
func (b bind) describe(q query, target netip.Addr) string {
	var where string
	switch {
	case b.Iface != "" && b.Iface != q.Iface && !b.loopback():
		where = "bound to interface " + b.Iface + " only"
	case b.AnyV4 && b.AnyV6:
		where = "all interfaces"
	case b.AnyV4:
		where = "all IPv4 interfaces"
	case b.AnyV6:
		where = "all IPv6 interfaces"
	case b.loopback():
		where = "loopback only"
	case b.Iface == q.Iface || (target.IsValid() && b.Addr == target):
		where = "the Tailscale address"
	default:
		where = "one specific address"
	}
	s := fmt.Sprintf("%s (%s)", b.Raw, where)
	if b.Process != "" {
		s += ", process " + b.Process
	}
	return s
}

// socketCovers reports whether some host socket on the port accepts a
// connection to target. It is false when that could not be established.
func socketCovers(ssOut string, ssErr error, q query, target netip.Addr) bool {
	covers, _ := socketCoverage(ssOut, ssErr, q, target)
	return covers
}

// socketCoverage reports whether some host socket on the port accepts a
// connection to target, and whether that is known at all. It is not known
// when ss could not be read, or when target is not known and a socket on the
// port is bound to one specific address that might or might not be it.
func socketCoverage(ssOut string, ssErr error, q query, target netip.Addr) (covers, known bool) {
	if ssErr != nil {
		return false, false
	}
	binds, err := parseSS(ssOut, q.Proto)
	if err != nil {
		return false, false
	}
	known = true
	for _, b := range binds {
		if b.Port != q.Port {
			continue
		}
		switch {
		case target.IsValid():
			covers = covers || b.covers(target, q.Iface)
		case b.wildcardFor(q.wantV6(), q.Iface):
			covers = true
		case b.loopback(), !b.onIface(q.Iface), !b.Addr.IsValid(), b.Addr.Is6() != q.wantV6():
			// Cannot be the Tailscale address in the family being checked.
		default:
			known = false
		}
	}
	return covers, covers || known
}

// evalListener answers layer 1 for the address the client would connect to.
//
// target is this host's Tailscale address in the family being checked; it is
// the zero Addr when Tailscale could not be read.
//
// A host socket and a Docker publication are two different ways a port can be
// served, so docker (the already evaluated Docker layer) matters here: Docker
// forwards a published port by NAT and needs no host socket when its userland
// proxy is off. Where no host socket covers the address, the answer therefore
// depends on what Docker said. stopped names the containers that are not
// running, offered as a hint when nothing serves the port.
func evalListener(ssOut string, ssErr error, q query, target netip.Addr, docker Layer, stopped []string) Layer {
	l := Layer{Name: LayerListener, Details: []string{}}
	if ssErr != nil {
		return unknownLayer(LayerListener,
			"The listening sockets could not be listed.",
			"running ss failed: "+firstLine(ssErr.Error()+" "+ssOut),
			"Check that ss (package iproute2) is installed and run: ss -H -ltn")
	}
	binds, err := parseSS(ssOut, q.Proto)
	if err != nil {
		return unknownLayer(LayerListener,
			"The listening sockets could not be read.",
			err.Error(),
			"Look at the socket list yourself: ss -ltn | grep :"+itoa(q.Port))
	}

	var mine []bind
	for _, b := range binds {
		if b.Port == q.Port {
			mine = append(mine, b)
			l.Details = append(l.Details, "Listening on "+b.describe(q, target))
		}
	}

	allLoopback, familyWildcard, onTailscale, otherFamily, covered := len(mine) > 0, false, false, false, false
	for _, b := range mine {
		allLoopback = allLoopback && b.loopback()
		familyWildcard = familyWildcard || b.wildcardFor(q.wantV6(), q.Iface)
		otherFamily = otherFamily || b.wildcardFor(!q.wantV6(), q.Iface)
		// Bound to the Tailscale interface with an address of the right family.
		if b.Iface == q.Iface && b.Addr.IsValid() {
			if b.Addr.Is6() == q.wantV6() {
				onTailscale = true
			} else {
				otherFamily = true
			}
		}
		covered = covered || (target.IsValid() && b.covers(target, q.Iface))
	}

	switch {
	case covered:
		l.State = StateOpen
		l.Summary = fmt.Sprintf("A service is listening on %s at an address that covers this host's Tailscale address %s.", q.label(), target)

	case !target.IsValid() && (familyWildcard || onTailscale):
		// Tailscale's address could not be read, but a wildcard socket covers
		// every address and a socket bound to the Tailscale interface is on it.
		l.State = StateOpen
		l.Summary = fmt.Sprintf("A service is listening on %s on an address reachable over Tailscale.", q.label())

	case docker.State == StateOpen:
		// No host socket serves the address, but Docker does.
		l.State = StateNotApplicable
		l.Summary = fmt.Sprintf("No host socket serves %s on the Tailscale address, but Docker publishes the port there: Docker forwards it by NAT and needs no listening socket when its userland proxy is off.", q.label())

	case docker.State == StateUnknown:
		return unknownLayer(LayerListener,
			fmt.Sprintf("No host socket serves %s on the Tailscale address, but Docker could not be read, and Docker can serve a published port without a host socket.", q.label()),
			"whether anything serves the port depends on Docker's published ports, which are unknown (see the Docker layer)",
			"Resolve the Docker layer first, then run this again.")

	case len(mine) == 0:
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("Nothing is listening on %s on this host.", q.label())
		l.Fix = fmt.Sprintf("Start the service that should own port %d, then run this again. If it is a Docker Compose service: `docker ps -a` shows whether its container is stopped, and `docker compose up -d` in its stack directory starts it.", q.Port)
		if len(stopped) > 0 {
			l.Details = append(l.Details, "Stopped containers on this host, in case one of them should own this port: "+strings.Join(stopped, ", "))
		}

	case allLoopback:
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("%s is listening on loopback only, so nothing outside this machine can connect to it.", q.label())
		l.Fix = fmt.Sprintf("Make the service listen on %s instead of loopback. That is the bind or listen address in the service's own configuration; restart it afterwards. %s", bindAdvice(target), bindWarning(q.wantV6()))
		if docker.State == StateBlocked {
			l.Summary += " The socket belongs to Docker's port publishing (see the Docker layer)."
			l.Fix = docker.Fix
		}

	case !target.IsValid():
		return unknownLayer(LayerListener,
			fmt.Sprintf("%s is listening on a specific address, and it could not be established whether that is this host's Tailscale address.", q.label()),
			"this host's Tailscale addresses could not be read (see the Tailscale filter layer)",
			"Compare the address shown by `ss -ltn | grep :"+itoa(q.Port)+"` with `tailscale ip`.")

	case otherIface(mine, target, q) != "":
		// The address is right and the interface is wrong. Advice to change
		// the address would send the reader after a setting that is already
		// correct.
		dev := otherIface(mine, target, q)
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("%s is listening on an address that covers this host's Tailscale address %s, but the socket is bound to interface %s, so connections arriving on %s do not reach it.", q.label(), target, dev, q.Iface)
		l.Fix = fmt.Sprintf("Remove the service's binding to interface %s, or bind it to %s instead. That is the interface or bind-to-device setting in the service's own configuration, not its listen address; restart it afterwards.", dev, q.Iface)

	default:
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("%s is listening, but not on this host's Tailscale address %s.", q.label(), target)
		l.Fix = fmt.Sprintf("Make the service listen on %s as well. That is the bind or listen address in the service's own configuration; restart it afterwards. %s", bindAdvice(target), bindWarning(q.wantV6()))
		if otherFamily {
			l.Summary += " It is listening for the other IP family only."
			l.Fix += " Or connect to this host's Tailscale address in the family it does listen on."
		}
	}
	return l
}

// otherIface names the interface of a socket that would cover target but for
// being bound to an interface other than the Tailscale one, or "" when there
// is no such socket.
func otherIface(binds []bind, target netip.Addr, q query) string {
	for _, b := range binds {
		unbound := b
		unbound.Iface = ""
		if !b.onIface(q.Iface) && unbound.covers(target, q.Iface) {
			return b.Iface
		}
	}
	return ""
}

// bindAdvice names the address a service should listen on.
func bindAdvice(target netip.Addr) string {
	if target.IsValid() {
		return "this host's Tailscale address " + target.String()
	}
	return "this host's Tailscale address"
}

// bindWarning says what the usual shortcut would do as well.
func bindWarning(v6 bool) string {
	every := "0.0.0.0"
	if v6 {
		every = "[::]"
	}
	return "(" + every + " would open it on every address this host has, a public one included.)"
}

func itoa(n int) string { return strconv.Itoa(n) }

// firstLine trims a message to its first non-empty line.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}
