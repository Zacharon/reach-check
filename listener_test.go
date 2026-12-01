package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseSS(t *testing.T) {
	binds, err := parseSS(fixture(t, "ss_tcp.txt"), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if len(binds) != 14 {
		t.Fatalf("parsed %d sockets, want 14", len(binds))
	}
	find := func(raw string) bind {
		t.Helper()
		for _, b := range binds {
			if b.Raw == raw {
				return b
			}
		}
		t.Fatalf("no socket %q", raw)
		return bind{}
	}

	if b := find("127.0.0.53%lo:53"); !b.loopback() || b.Iface != "lo" || b.Port != 53 {
		t.Errorf("scoped loopback parsed as %+v", b)
	}
	if b := find("0.0.0.0:22"); !b.AnyV4 || b.AnyV6 {
		t.Errorf("0.0.0.0 must cover IPv4 only: %+v", b)
	}
	if b := find("[::]:22"); b.AnyV4 || !b.AnyV6 {
		t.Errorf("[::] must cover IPv6 only: %+v", b)
	}
	if b := find("*:8096"); !b.AnyV4 || !b.AnyV6 {
		t.Errorf("* must cover both families: %+v", b)
	}
	if b := find("[fd7a:115c:a1e0::1]%tailscale0:7443"); b.Addr != hostV6 || b.Iface != "tailscale0" {
		t.Errorf("scoped IPv6 parsed as %+v", b)
	}
	if b := find("0.0.0.0:9000"); b.Process != "exampled" {
		t.Errorf("process = %q, want exampled", b.Process)
	}

	udp, err := parseSS(fixture(t, "ss_udp.txt"), "udp")
	if err != nil {
		t.Fatal(err)
	}
	if last := udp[len(udp)-1]; last.Iface != "eth0" || last.Port != 546 || !last.Addr.Is6() {
		t.Errorf("scope inside brackets parsed as %+v", last)
	}
}

func TestListenerLayer(t *testing.T) {
	ss := fixture(t, "ss_tcp.txt")
	none := Layer{Name: LayerDocker, State: StateNotApplicable}

	cases := []struct {
		name   string
		port   int
		from   netip.Addr
		target netip.Addr
		want   State
		says   string
	}{
		{"all IPv4 interfaces", 22, clientV4, hostV4, StateOpen, ""},
		{"both families", 8096, clientV4, hostV4, StateOpen, ""},
		{"bound to the Tailscale address", 3001, clientV4, hostV4, StateOpen, ""},
		{"scoped to the Tailscale interface", 7443, clientV4, hostV4, StateOpen, ""},
		{"loopback only", 631, clientV4, hostV4, StateBlocked, "loopback only"},
		{"nothing listening", 5000, clientV4, hostV4, StateBlocked, "Nothing is listening"},
		{"bound to a LAN address only", 7200, clientV4, hostV4, StateBlocked, "not on this host's Tailscale address"},
		{"IPv6 question, IPv6 wildcard", 22, clientV6, hostV6, StateOpen, ""},
		{"IPv6 question, IPv4-only socket", 9000, clientV6, hostV6, StateBlocked, "other IP family"},
		// When Tailscale's address is not known, only the certain cases get an answer.
		{"address unknown, wildcard", 22, clientV4, netip.Addr{}, StateOpen, ""},
		{"address unknown, loopback", 631, clientV4, netip.Addr{}, StateBlocked, "loopback only"},
		{"address unknown, specific address", 3001, clientV4, netip.Addr{}, StateUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := ask(c.port)
			q.From = c.from
			l := evalListener(ss, nil, q, c.target, none, nil)
			wantState(t, l, c.want)
			wantContains(t, l.Summary, c.says)
		})
	}
}

func TestListenerCannotBeRead(t *testing.T) {
	none := Layer{Name: LayerDocker, State: StateNotApplicable}

	l := evalListener("", errors.New("the program is not installed"), ask(22), hostV4, none, nil)
	wantState(t, l, StateUnknown)

	// One line that does not parse makes the whole answer unknown: that socket
	// might be the one in question.
	garbled := fixture(t, "ss_tcp.txt") + "LISTEN 0 128 what-is-this 0.0.0.0:*\n"
	l = evalListener(garbled, nil, ask(22), hostV4, none, nil)
	wantState(t, l, StateUnknown)
}

func TestListenerAndDocker(t *testing.T) {
	ss := fixture(t, "ss_tcp.txt")
	in := dockerInput{Body: []byte(fixture(t, "docker_containers.json"))}

	// Published by Docker with the userland proxy off: no socket, still served.
	q := ask(8500)
	l := evalListener(ss, nil, q, hostV4, evalDocker(in, q, hostV4, false), nil)
	wantState(t, l, StateNotApplicable)
	wantContains(t, l.Summary, "Docker publishes the port")

	// A loopback socket that is Docker's gets Docker's fix, not generic advice.
	q = ask(7001)
	docker := evalDocker(in, q, hostV4, false)
	l = evalListener(ss, nil, q, hostV4, docker, nil)
	wantState(t, l, StateBlocked)
	if l.Fix != docker.Fix {
		t.Errorf("listener fix = %q, want Docker's fix %q", l.Fix, docker.Fix)
	}

	// Nothing listening: stopped containers are offered as a hint.
	l = evalListener(ss, nil, ask(5000), hostV4, Layer{State: StateNotApplicable}, stoppedContainers(in))
	wantState(t, l, StateBlocked)
	if !strings.Contains(strings.Join(l.Details, "\n"), "media") {
		t.Errorf("stopped container not mentioned: %v", l.Details)
	}
}
