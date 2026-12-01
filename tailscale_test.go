package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestFilterLayer(t *testing.T) {
	in := tsGood(t)
	nobody := netip.Addr{}

	cases := []struct {
		name  string
		port  int
		proto string
		from  netip.Addr
		want  State
		says  string
	}{
		{"filter accepts", 22, "tcp", clientV4, StateOpen, "accepts TCP port 22 from 100.64.0.2"},
		{"filter accepts, port inside a range", 3001, "tcp", clientV4, StateOpen, ""},
		{"filter rejects: port absent", 9000, "tcp", clientV4, StateBlocked, "no rule accepting TCP port 9000 from 100.64.0.2"},
		{"filter rejects: port open to another peer only", 8080, "tcp", clientV4, StateBlocked, "from 100.64.0.2"},
		{"filter rejects: this peer is not the allowed one", 22, "tcp", otherV4, StateBlocked, "from 100.64.0.3"},
		{"open to everyone", 443, "tcp", otherV4, StateOpen, ""},
		{"UDP accepted", 53, "udp", clientV4, StateOpen, ""},
		{"UDP rule does not open TCP", 53, "tcp", clientV4, StateBlocked, ""},
		{"ICMP rule covering every port does not open TCP", 4000, "tcp", clientV4, StateBlocked, ""},
		{"IPv6 peer accepted", 8096, "tcp", clientV6, StateOpen, ""},
		{"IPv6 peer rejected: rule is IPv4 only", 7000, "tcp", clientV6, StateBlocked, ""},
		// No peer named: only the two certain cases get an answer.
		{"no peer, open to everyone", 443, "tcp", nobody, StateOpen, "every peer"},
		{"no peer, open to no one", 9000, "tcp", nobody, StateBlocked, "any peer"},
		{"no peer, open to some", 22, "tcp", nobody, StateUnknown, "some peers only"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := ask(c.port)
			q.Proto, q.From = c.proto, c.from
			l := evalFilter(in, q, pickTarget(tsSelf(in), q))
			wantState(t, l, c.want)
			wantContains(t, l.Summary, c.says)
		})
	}
}

func TestFilterFixPointsAtTheAdminConsole(t *testing.T) {
	in := tsGood(t)
	l := evalFilter(in, ask(9000), hostV4)
	wantState(t, l, StateBlocked)
	for _, want := range []string{"Tailscale admin console", "login.tailscale.com/admin/acls", `"src": ["100.64.0.2"]`, `"dst": ["100.64.0.1:9000"]`} {
		wantContains(t, l.Fix, want)
	}
}

func TestFilterNodeState(t *testing.T) {
	in := tsGood(t)
	in.Status = ok(`{"BackendState":"Stopped","Self":{"TailscaleIPs":["100.64.0.1"]}}`)
	l := evalFilter(in, ask(22), hostV4)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "tailscale up")

	in = tsGood(t)
	in.Prefs = ok(`{"ShieldsUp":true,"NetfilterMode":2}`)
	l = evalFilter(in, ask(22), hostV4)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "--shields-up=false")
}

// Every way the filter can fail to be read must come out unknown, never open.
func TestFilterCannotBeRead(t *testing.T) {
	denied := apiResult{Body: []byte("debug access denied\n"), Code: 403}
	down := apiResult{Err: errors.New("dial unix /var/run/tailscale/tailscaled.sock: connect: no such file or directory")}

	breakIt := map[string]func(*tsInput){
		"status unreachable":   func(in *tsInput) { in.Status = down },
		"status not JSON":      func(in *tsInput) { in.Status = ok("<html>") },
		"prefs unreachable":    func(in *tsInput) { in.Prefs = down },
		"prefs not JSON":       func(in *tsInput) { in.Prefs = ok("nope") },
		"filter refused (403)": func(in *tsInput) { in.Matches = denied },
		"filter unreachable":   func(in *tsInput) { in.Matches = down },
		"filter not JSON":      func(in *tsInput) { in.Matches = ok("not json") },
		"filter is an object":  func(in *tsInput) { in.Matches = ok(`{"error":"x"}`) },
		"filter has a bad source": func(in *tsInput) {
			in.Matches = ok(`[{"IPProto":[6],"Srcs":["bogus"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":22,"Last":22}}]}]`)
		},
		"filter has a bad dest": func(in *tsInput) {
			in.Matches = ok(`[{"IPProto":[6],"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"bogus","Ports":{"First":22,"Last":22}}]}]`)
		},
		"filter has mistyped fields": func(in *tsInput) { in.Matches = ok(`[{"IPProto":"tcp","Srcs":"all"}]`) },
	}
	// An HTTP error is an error even when its body happens to parse. Port 22
	// would read as open from these bodies if the status code were ignored.
	good := tsGood(t)
	breakIt["filter HTTP 403 with a usable body"] = func(in *tsInput) { in.Matches = apiResult{Code: 403, Body: good.Matches.Body} }
	breakIt["prefs HTTP 500 with a usable body"] = func(in *tsInput) { in.Prefs = apiResult{Code: 500, Body: good.Prefs.Body} }
	breakIt["filter transport error with a usable body"] = func(in *tsInput) {
		in.Matches = apiResult{Code: 200, Body: good.Matches.Body, Err: errors.New("unexpected EOF")}
	}

	for name, breakFn := range breakIt {
		t.Run(name, func(t *testing.T) {
			in := tsGood(t)
			breakFn(&in)
			q := ask(22)
			wantState(t, evalFilter(in, q, pickTarget(tsSelf(in), q)), StateUnknown)
		})
	}

	// The status is also where this host's address comes from. When it cannot
	// be trusted there is no address, and nothing is evaluated against a guess.
	in := tsGood(t)
	in.Status = apiResult{Code: 500, Body: good.Status.Body}
	if self := tsSelf(in); self != nil {
		t.Errorf("addresses taken from a failed status read: %v", self)
	}
	wantState(t, evalFilter(in, ask(22), hostV4), StateUnknown)
}

func TestFilterNoAddressInFamily(t *testing.T) {
	in := tsGood(t)
	in.Status = ok(`{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]}}`)
	q := ask(22)
	q.From = clientV6
	wantState(t, evalFilter(in, q, pickTarget(tsSelf(in), q)), StateUnknown)
}

func TestFilterCapabilityRules(t *testing.T) {
	// A rule that admits peers by capability cannot be evaluated here. It must
	// not be read as "blocked", and certainly not as "open".
	in := tsGood(t)
	in.Matches = ok(`[{"IPProto":[6],"Srcs":[],"SrcCaps":["example.com/cap/some-capability"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":22,"Last":22}}]}]`)
	wantState(t, evalFilter(in, ask(22), hostV4), StateUnknown)

	noPeer := ask(22)
	noPeer.From = netip.Addr{}
	wantState(t, evalFilter(in, noPeer, hostV4), StateUnknown)

	// A capability rule for another port changes nothing.
	wantState(t, evalFilter(in, ask(8096), hostV4), StateBlocked)
}

// tailscaled's own PeerAPI port is admitted by a hook inside tailscaled, not by
// the filter list. Found on a real host: the list had no rule for it and a
// connection succeeded. The list's silence must not be reported as "blocked".
func TestFilterPeerAPIPortIsNotJudgedFromTheList(t *testing.T) {
	in := tsGood(t)
	l := evalFilter(in, ask(50001), hostV4)
	wantState(t, l, StateUnknown)
	wantContains(t, l.Summary, "PeerAPI")

	noPeer := ask(50001)
	noPeer.From = netip.Addr{}
	wantState(t, evalFilter(in, noPeer, hostV4), StateUnknown)

	q := ask(50002)
	q.From = clientV6
	wantState(t, evalFilter(in, q, hostV6), StateUnknown)

	// An explicit rule for the port still counts.
	allowed := tsGood(t)
	allowed.Matches = ok(`[{"IPProto":[6],"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":0,"Last":65535}}]}]`)
	wantState(t, evalFilter(allowed, ask(50001), hostV4), StateOpen)

	// The IPv6 listener's port means nothing on the IPv4 address, and the
	// exception is for TCP only.
	wantState(t, evalFilter(in, ask(50002), hostV4), StateBlocked)
	udp := ask(50001)
	udp.Proto = "udp"
	wantState(t, evalFilter(in, udp, hostV4), StateBlocked)
}

func TestFilterEmptyProtocolListMeansTCPAndUDP(t *testing.T) {
	in := tsGood(t)
	in.Matches = ok(`[{"IPProto":[],"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":1000,"Last":2000}}]}]`)
	for _, proto := range []string{"tcp", "udp"} {
		q := ask(1500)
		q.Proto = proto
		wantState(t, evalFilter(in, q, hostV4), StateOpen)
	}
	wantState(t, evalFilter(in, ask(2001), hostV4), StateBlocked)
}

func TestFilterListsAcceptedSources(t *testing.T) {
	in := tsGood(t)
	q := ask(22)
	q.From = otherV4
	l := evalFilter(in, q, hostV4)
	wantState(t, l, StateBlocked)
	if !strings.Contains(strings.Join(l.Details, "\n"), "100.64.0.2") {
		t.Errorf("the sources that are accepted should be listed: %v", l.Details)
	}
}

func TestTailscaleFacts(t *testing.T) {
	in := tsGood(t)
	self := tsSelf(in)
	if len(self) != 2 || self[0] != hostV4 || self[1] != hostV6 {
		t.Errorf("self = %v", self)
	}
	if mode, known := tsNetfilterMode(in); !known || mode != netfilterOn {
		t.Errorf("netfilter mode = %d, known = %v", mode, known)
	}
	in.Prefs = ok(`{"ShieldsUp":false}`)
	if _, known := tsNetfilterMode(in); known {
		t.Error("a missing NetfilterMode must not be reported as known")
	}
	in.Status = apiResult{Code: 500}
	if tsSelf(in) != nil {
		t.Error("an unreadable status must yield no addresses")
	}
}
