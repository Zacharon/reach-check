package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// Layer 4: does this node's Tailscale packet filter accept the port from the
// peer in question?
//
// Source: tailscaled's LocalAPI on its Unix socket. Three reads:
//
//	/localapi/v0/status?peers=false          BackendState, Self.TailscaleIPs, Health
//	/localapi/v0/prefs                       ShieldsUp, NetfilterMode
//	/localapi/v0/debug?action=current-netmap PacketFilter, the filter the node is enforcing,
//	                                         and which peers are quarantined
//
// The filter is a list of matches. A packet is accepted when one match has its
// protocol, a source prefix containing its source, and a destination whose
// prefix contains its destination and whose port range contains its port:
//
//	{"IPProto":[6],"Srcs":["100.64.0.2/32"],"SrcCaps":null,
//	 "Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":8096,"Last":8096}}],"Caps":[]}
//
// The same list is what `tailscale debug netmap` prints under "PacketFilter".
// readFilter in host.go says how older releases are asked. Tailscale documents
// all of these as debug interfaces, so their shape may change with a Tailscale
// release; when it does not parse, the layer is unknown.

// apiResult is one LocalAPI response.
type apiResult struct {
	Body []byte
	Code int   // HTTP status
	Err  error // transport failure
}

// problem describes why the result is unusable, or "" when it is fine.
func (r apiResult) problem() string {
	switch {
	case r.Err != nil:
		return firstLine(r.Err.Error())
	case r.Code != 200:
		return fmt.Sprintf("HTTP %d: %s", r.Code, firstLine(string(r.Body)))
	}
	return ""
}

// tsInput is everything read from tailscaled.
type tsInput struct {
	Status  apiResult
	Prefs   apiResult
	Matches apiResult
	// Addresses of the peers Tailscale does not let start a connection to this
	// node, whatever the filter says. A device shared in from another tailnet
	// is one.
	Quarantined []netip.Prefix
	// Set when this Tailscale release does not say which peers those are.
	QuarantineUnread bool
}

type tsStatus struct {
	BackendState string
	Health       []string // warnings, as `tailscale status` prints them
	Self         struct {
		TailscaleIPs []string
		PeerAPIURL   []string // tailscaled's own peer-to-peer service, e.g. "http://100.64.0.1:50001"
	}
}

// ownsPort reports whether addr:port is tailscaled's own PeerAPI listener.
//
// Tailscale admits peers to that port through a hook inside tailscaled, not
// through the packet filter list, so the list says nothing about it. This was
// found on a real host: the list had no rule for the port and a connection to
// it succeeded.
func (st tsStatus) ownsPort(addr netip.Addr, port int) bool {
	for _, raw := range st.Self.PeerAPIURL {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		ap, err := netip.ParseAddrPort(u.Host)
		if err == nil && ap.Addr().Unmap() == addr && int(ap.Port()) == port {
			return true
		}
	}
	return false
}

// Pointers, so that a field missing from the response is told apart from a
// false or zero value. A missing field makes the layer unknown.
type tsPrefs struct {
	ControlURL    string // empty means Tailscale's own control server
	ShieldsUp     *bool
	NetfilterMode *int // 0 off, 1 no-divert, 2 on
}

// policyPlace says where the access policy that governs this node is edited. A
// node that another control server runs (headscale, for example) is not governed
// by the policy in Tailscale's admin console.
func (p tsPrefs) policyPlace() string {
	switch p.ControlURL {
	case "", "https://controlplane.tailscale.com", "https://login.tailscale.com":
		return "Tailscale admin console, Access controls (" + aclConsole + ")"
	}
	return "The access policy on this tailnet's control server, " + p.ControlURL + " (with headscale: edit the policy file and reload headscale)"
}

type tsMatch struct {
	IPProto []*int // pointers, so that a null entry is told apart from protocol 0
	Srcs    []string
	SrcCaps []string
	Dsts    []struct {
		Net   string
		Ports struct{ First, Last *int }
	}
}

// parseMatches reads the packet filter. It insists on the shape it knows: a
// list, each entry with its "IPProto", "Srcs" and "Dsts" keys, each destination
// with both port bounds in range. Anything else is an error, because an entry
// read as empty would look like "no rule", and a missing bound would widen a rule.
func parseMatches(body []byte) ([]tsMatch, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		return nil, fmt.Errorf("expected a list of matches, got: %s", firstLine(string(body)))
	}
	var keys []map[string]json.RawMessage
	if err := json.Unmarshal(body, &keys); err != nil {
		return nil, err
	}
	for i, m := range keys {
		for _, k := range []string{"IPProto", "Srcs", "Dsts"} {
			if _, ok := m[k]; !ok {
				return nil, fmt.Errorf("match %d has no %q field", i, k)
			}
		}
		if string(m["IPProto"]) == "null" {
			return nil, fmt.Errorf("match %d has no protocol list", i)
		}
	}
	var matches []tsMatch
	if err := json.Unmarshal(body, &matches); err != nil {
		return nil, err
	}
	for i, m := range matches {
		for _, p := range m.IPProto {
			if p == nil || *p < 0 || *p > 255 {
				return nil, fmt.Errorf("match %d has a protocol entry that is not a protocol number", i)
			}
		}
		for _, d := range m.Dsts {
			first, last := d.Ports.First, d.Ports.Last
			if first == nil || last == nil || *first < 0 || *last > 65535 || *first > *last {
				return nil, fmt.Errorf("match %d has a destination without a valid port range", i)
			}
		}
	}
	return matches, nil
}

// Tailscale's netfilter modes, from its preferences.
const netfilterOn = 2

// tsSelf returns this host's Tailscale addresses, or nil when the status
// could not be read.
func tsSelf(in tsInput) []netip.Addr {
	if in.Status.problem() != "" {
		return nil
	}
	var st tsStatus
	if json.Unmarshal(in.Status.Body, &st) != nil {
		return nil
	}
	var ips []netip.Addr
	for _, s := range st.Self.TailscaleIPs {
		if ip, err := netip.ParseAddr(s); err == nil {
			ips = append(ips, ip.Unmap())
		}
	}
	return ips
}

// tsRunning reports whether tailscaled says it is connected to the tailnet. It
// is false when that could not be read.
func tsRunning(in tsInput) bool {
	var st tsStatus
	return in.Status.problem() == "" && json.Unmarshal(in.Status.Body, &st) == nil && st.BackendState == "Running"
}

// tsNetfilterMode returns Tailscale's netfilter mode, and whether it is known.
func tsNetfilterMode(in tsInput) (int, bool) {
	if in.Prefs.problem() != "" {
		return 0, false
	}
	var p tsPrefs
	if json.Unmarshal(in.Prefs.Body, &p) != nil || p.NetfilterMode == nil {
		return 0, false
	}
	return *p.NetfilterMode, true
}

// pickTarget chooses the host address everything is evaluated for: this
// host's Tailscale address in the family of the question.
func pickTarget(self []netip.Addr, q query) netip.Addr {
	for _, ip := range self {
		if ip.Is6() == q.wantV6() {
			return ip
		}
	}
	return netip.Addr{}
}

const aclConsole = "https://login.tailscale.com/admin/acls/file"

// evalFilter answers layer 4.
func evalFilter(in tsInput, q query, target netip.Addr) Layer {
	l := Layer{Name: LayerFilter, Details: []string{}}
	const look = "Check that tailscaled is running: tailscale status"

	if p := in.Status.problem(); p != "" {
		return unknownLayer(LayerFilter, "Tailscale's state could not be read.", "reading tailscaled's status failed: "+p, look)
	}
	var st tsStatus
	if err := json.Unmarshal(in.Status.Body, &st); err != nil {
		return unknownLayer(LayerFilter, "Tailscale's state could not be understood.", "unexpected status from tailscaled: "+err.Error(), look)
	}
	switch st.BackendState {
	case "Running":
	case "Stopped", "NeedsLogin", "NeedsMachineAuth", "NoState", "Starting":
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("Tailscale is not connected on this host (state %q), so nothing can reach it over Tailscale.", st.BackendState)
		l.Fix = "Connect this host to the tailnet: sudo tailscale up (see `tailscale status` for what it is waiting on)"
		return l
	default:
		return unknownLayer(LayerFilter, "Tailscale's state could not be understood.", fmt.Sprintf("tailscaled reported a backend state this tool does not know: %q", st.BackendState), look)
	}
	if !target.IsValid() {
		family := "IPv4"
		if q.wantV6() {
			family = "IPv6"
		}
		return unknownLayer(LayerFilter,
			"This host reported no Tailscale "+family+" address, so there is nothing to evaluate the filter against.",
			"tailscaled's status lists no "+family+" address for this node",
			"See what the node has: tailscale ip")
	}

	if p := in.Prefs.problem(); p != "" {
		return unknownLayer(LayerFilter, "Tailscale's preferences could not be read, so shields-up cannot be ruled out.", "reading tailscaled's prefs failed: "+p, "Look yourself: tailscale debug prefs")
	}
	var prefs tsPrefs
	if err := json.Unmarshal(in.Prefs.Body, &prefs); err != nil {
		return unknownLayer(LayerFilter, "Tailscale's preferences could not be understood.", "unexpected prefs from tailscaled: "+err.Error(), "Look yourself: tailscale debug prefs")
	}
	if prefs.ShieldsUp == nil {
		return unknownLayer(LayerFilter, "Tailscale's preferences do not say whether shields-up is on, so it cannot be ruled out.", "the prefs from tailscaled have no ShieldsUp field", "Look yourself: tailscale debug prefs")
	}
	if *prefs.ShieldsUp {
		l.State = StateBlocked
		l.Summary = "Tailscale shields-up is on: this node refuses every incoming connection, whatever the ACL says."
		l.Fix = "Turn shields-up off: sudo tailscale set --shields-up=false (this lets in everything the ACL allows, on every port)"
		return l
	}

	// Tailscale throws the whole filter away, and refuses every connection, when
	// the control server sends one that breaks tailnet lock. The rules it holds
	// are then not the rules it enforces.
	for _, h := range st.Health {
		if strings.Contains(strings.ToLower(h), "invalid packet filter") {
			return unknownLayer(LayerFilter,
				"Tailscale says it was sent an invalid packet filter, so the rules it holds are not the ones it enforces.",
				"tailscaled's own health warning: "+firstLine(h),
				"Look at the warnings in `tailscale status`, and at `tailscale lock status`. An ACL rule for this port does not settle this.")
		}
	}

	const filterHelp = "Run as root or as the Tailscale operator user. To look yourself: tailscale debug netmap (the PacketFilter section)"
	if p := in.Matches.problem(); p != "" {
		return unknownLayer(LayerFilter, "The node's packet filter could not be read.", "reading the packet filter from tailscaled failed: "+p, filterHelp)
	}
	matches, err := parseMatches(in.Matches.Body)
	if err != nil {
		return unknownLayer(LayerFilter, "The node's packet filter could not be understood.", "unexpected packet filter from tailscaled: "+err.Error(), filterHelp)
	}

	// Collect every source that some match accepts for (proto, target, port).
	protoNum := 6
	if q.Proto == "udp" {
		protoNum = 17
	}
	var sources []netip.Prefix
	byCapability := false
	for _, m := range matches {
		// An entry whose protocol list is empty matches nothing. A policy rule
		// that names no protocol does not arrive here as an empty list:
		// tailscaled has written out the protocols it stands for by then.
		if !containsInt(m.IPProto, protoNum) {
			continue
		}
		hits := false
		for _, d := range m.Dsts {
			pfx, err := netip.ParsePrefix(d.Net)
			if err != nil {
				return unknownLayer(LayerFilter, "The node's packet filter could not be understood.", fmt.Sprintf("unreadable destination %q in the packet filter", d.Net), filterHelp)
			}
			if pfx.Contains(target) && *d.Ports.First <= q.Port && q.Port <= *d.Ports.Last {
				hits = true
			}
		}
		if !hits {
			continue
		}
		if len(m.SrcCaps) > 0 {
			byCapability = true
		}
		for _, s := range m.Srcs {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return unknownLayer(LayerFilter, "The node's packet filter could not be understood.", fmt.Sprintf("unreadable source %q in the packet filter", s), filterHelp)
			}
			if pfx.Addr().Is6() == q.wantV6() {
				sources = append(sources, pfx)
			}
		}
	}
	if len(sources) > 0 {
		l.Details = append(l.Details, fmt.Sprintf("Sources the filter accepts on %s to %s: %s", q.label(), target, joinPrefixes(sources)))
	}

	fix := func(src string) string {
		return fmt.Sprintf("%s. Add a rule that lets the client reach this host on %s port %d, for example {\"action\": \"accept\", \"proto\": \"%s\", \"src\": [\"%s\"], \"dst\": [\"%s:%d\"]} (use the tag, user or host alias your policy normally uses in place of the addresses). Save it; the node gets the new filter within seconds. Then run this again.",
			prefs.policyPlace(), q.Proto, q.Port, q.Proto, src, target, q.Port)
	}
	// A port with no rule in the list is blocked, with one known exception:
	// tailscaled's own PeerAPI port, which the list does not govern.
	peerAPI := q.Proto == "tcp" && st.ownsPort(target, q.Port)
	peerAPIUnknown := func() Layer {
		return unknownLayer(LayerFilter,
			fmt.Sprintf("%s is tailscaled's own PeerAPI port. Tailscale decides who may reach it by a rule of its own, outside the packet filter list.", q.label()),
			"the packet filter list has no rule for this port, but it does not govern tailscaled's own PeerAPI port, and the rule that does is not exposed",
			"Only a real connection answers this: from the client, run reachcheck check <ssh-target> "+itoa(q.Port))
	}
	capReason := "a rule admits peers to this port by node capability rather than by address, which this tool cannot evaluate"
	capHelp := "Review the policy. " + prefs.policyPlace()

	accepted := func(summary string) Layer {
		l.State, l.Summary = StateOpen, summary
		if in.QuarantineUnread {
			l.Details = append(l.Details, "Not read: which peers Tailscale quarantines. Releases before 1.98 do not say it here. A quarantined peer cannot start a connection, whatever the filter accepts.")
		}
		return l
	}

	if q.From.IsValid() {
		for _, pfx := range in.Quarantined {
			if pfx.Contains(q.From) {
				l.State = StateBlocked
				l.Summary = fmt.Sprintf("Tailscale quarantines %s: that device may answer connections from this tailnet but not start one, whatever the ACL says.", q.From)
				l.Fix = "No ACL rule changes this. If that device was shared into this tailnet from another one, share this host with its owner as well (admin console, Machines, Share): https://tailscale.com/kb/1084/sharing. Otherwise connect from this side."
				return l
			}
		}
		for _, pfx := range sources {
			if pfx.Contains(q.From) {
				return accepted(fmt.Sprintf("The packet filter accepts %s from %s.", q.label(), q.From))
			}
		}
		if peerAPI {
			return peerAPIUnknown()
		}
		if byCapability {
			return unknownLayer(LayerFilter, fmt.Sprintf("No address rule accepts %s from %s, but a capability rule might.", q.label(), q.From), capReason, capHelp)
		}
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("The packet filter has no rule accepting %s from %s. Tailscale drops the connection before it reaches the host's network stack.", q.label(), q.From)
		if len(sources) == 0 {
			l.Details = append(l.Details, fmt.Sprintf("No peer at all is allowed to reach %s on this node.", q.label()))
		}
		l.Fix = fix(q.From.String())
		return l
	}

	// No peer was named. Only the two certain cases get an answer.
	everyone := false
	for _, pfx := range sources {
		everyone = everyone || pfx.Bits() == 0
	}
	switch {
	case everyone && len(in.Quarantined) > 0:
		return unknownLayer(LayerFilter,
			fmt.Sprintf("The packet filter accepts %s from every peer, but Tailscale quarantines some peers, and those cannot start a connection whatever the filter says.", q.label()),
			"no peer was named, and the answer is not the same for all of them",
			"Name the peer: --from <the client's Tailscale IP>")
	case everyone:
		return accepted(fmt.Sprintf("The packet filter accepts %s from every peer.", q.label()))
	case peerAPI:
		return peerAPIUnknown()
	case len(sources) == 0 && !byCapability:
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("The packet filter has no rule accepting %s from any peer. Tailscale drops the connection before it reaches the host's network stack.", q.label())
		l.Fix = fix("<the client's Tailscale IP>")
	case len(sources) == 0:
		return unknownLayer(LayerFilter, fmt.Sprintf("No address rule accepts %s, but a capability rule might.", q.label()), capReason, capHelp)
	default:
		details := l.Details
		l = unknownLayer(LayerFilter,
			fmt.Sprintf("The packet filter accepts %s from some peers only, and no peer was named.", q.label()),
			"whether the port is open depends on which peer is asking",
			"Name the peer: add --from <the client's Tailscale IP>")
		l.Details = details
	}
	return l
}

func containsInt(xs []*int, x int) bool {
	for _, v := range xs {
		if v != nil && *v == x {
			return true
		}
	}
	return false
}

func joinPrefixes(ps []netip.Prefix) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range ps {
		s := p.String()
		if p.IsSingleIP() {
			s = p.Addr().String()
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
