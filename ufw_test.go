package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// Where the ufw and iptables fixtures come from is in testdata/README.md.

func TestParseUfwStatus(t *testing.T) {
	st, err := parseUfwStatus(fixture(t, "ufw_active.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Active || st.DefaultIn != "deny" {
		t.Fatalf("active = %v, default incoming = %q", st.Active, st.DefaultIn)
	}
	if len(st.Rules) != 12 {
		t.Fatalf("parsed %d rules, want 12", len(st.Rules))
	}
	for _, r := range st.Rules {
		if r.Unparsed {
			t.Errorf("rule not understood: %q", r.Raw)
		}
	}
	rule := func(i int) ufwRule { return st.Rules[i] }

	if r := rule(1); r.Action != "allow" || r.Dir != "in" || r.Iface != "tailscale0" || r.Proto != "tcp" || !inRanges(r.Ports, 8096) || r.Src.IsValid() {
		t.Errorf("interface rule parsed as %+v", r)
	}
	if r := rule(2); r.Action != "deny" {
		t.Errorf("deny rule parsed as %+v", r)
	}
	if r := rule(3); r.Src != netip.MustParsePrefix("100.64.0.2/32") {
		t.Errorf("source address parsed as %v", r.Src)
	}
	if r := rule(4); !inRanges(r.Ports, 5000) || !inRanges(r.Ports, 5010) || inRanges(r.Ports, 5011) {
		t.Errorf("port range (with a trailing comment) parsed as %+v", r.Ports)
	}
	if r := rule(5); !inRanges(r.Ports, 80) || !inRanges(r.Ports, 443) || inRanges(r.Ports, 81) {
		t.Errorf("port list parsed as %+v", r.Ports)
	}
	if r := rule(6); r.Dst != netip.MustParsePrefix("192.0.2.10/32") || !inRanges(r.Ports, 7200) {
		t.Errorf("destination address parsed as %+v", r)
	}
	if r := rule(8); r.Proto != "udp" || r.Src != netip.MustParsePrefix("100.64.0.0/10") {
		t.Errorf("CIDR source parsed as %+v", r)
	}
	if r := rule(9); r.Dir != "out" {
		t.Errorf("outgoing rule parsed as %+v", r)
	}
	if r := rule(11); !r.V6 || r.Iface != "tailscale0" {
		t.Errorf("IPv6 interface rule parsed as %+v", r)
	}

	if st, err := parseUfwStatus(fixture(t, "ufw_inactive.txt")); err != nil || st.Active {
		t.Errorf("inactive status: active = %v, err = %v", st.Active, err)
	}
	if _, err := parseUfwStatus(fixture(t, "ufw_not_root.txt")); err == nil {
		t.Error("an error message must not parse as a status")
	}

	app, err := parseUfwStatus(fixture(t, "ufw_app_profile.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !app.Rules[0].Unparsed || app.Rules[0].Action != "allow" {
		t.Errorf("an application profile must be kept as not understood, with its action: %+v", app.Rules[0])
	}
}

func TestUfwDecide(t *testing.T) {
	st, err := parseUfwStatus(fixture(t, "ufw_active.txt"))
	if err != nil {
		t.Fatal(err)
	}
	nobody := netip.Addr{}

	cases := []struct {
		name  string
		port  int
		proto string
		from  netip.Addr
		want  string
	}{
		{"allowed on every interface", 22, "tcp", clientV4, "allow"},
		{"allowed on the Tailscale interface", 8096, "tcp", clientV4, "allow"},
		{"explicit deny", 9000, "tcp", clientV4, "deny"},
		{"no rule: default deny", 4000, "tcp", clientV4, "deny"},
		{"allowed for this source", 7443, "tcp", clientV4, "allow"},
		{"not allowed for another source", 7443, "tcp", otherV4, "deny"},
		{"depends on a source nobody gave", 7443, "tcp", nobody, "undecidable"},
		{"inside a port range", 5005, "tcp", clientV4, "allow"},
		{"in a port list", 443, "tcp", clientV4, "allow"},
		{"rule is for another destination address", 7200, "tcp", clientV4, "deny"},
		{"rule is for another interface", 9100, "tcp", clientV4, "deny"},
		{"outgoing rule does not allow incoming", 7000, "tcp", clientV4, "deny"},
		{"UDP from a CIDR", 53, "udp", clientV4, "allow"},
		{"TCP rule does not allow UDP", 22, "udp", clientV4, "deny"},
		{"IPv6 rule for an IPv6 peer", 8096, "tcp", clientV6, "allow"},
		{"IPv4 rule does not cover an IPv6 peer", 443, "tcp", clientV6, "deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := ask(c.port)
			q.Proto, q.From = c.proto, c.from
			target := hostV4
			if q.wantV6() {
				target = hostV6
			}
			if d := ufwDecide(st, q, target); d.Outcome != c.want {
				t.Errorf("outcome = %q (%s), want %q", d.Outcome, d.Why, c.want)
			}
		})
	}
}

func TestUfwStatusOddities(t *testing.T) {
	// A status this tool does not know is an error, not "inactive".
	if _, err := parseUfwStatus("Status: pending\n"); err == nil {
		t.Error("an unknown status was accepted")
	}

	// A port spec that is not a real port range is not understood, and so
	// stays in play instead of being skipped.
	for _, line := range []string{"0/tcp ALLOW IN Anywhere", "70000/tcp ALLOW IN Anywhere", "9000:8000/tcp ALLOW IN Anywhere"} {
		if r := parseUfwRule(line); !r.Unparsed {
			t.Errorf("%q was read as a valid rule: %+v", line, r)
		}
	}

	// LIMIT allows, with a condition the summary has to mention.
	st, err := parseUfwStatus("Status: active\nDefault: deny (incoming)\n--\n22/tcp LIMIT IN Anywhere\n")
	if err != nil {
		t.Fatal(err)
	}
	d := ufwDecide(st, ask(22), hostV4)
	if d.Outcome != "allow" || !d.Limited {
		t.Errorf("LIMIT decided as %+v", d)
	}
	l := evalUfw(ufwInput{Status: cmdResult{Out: "Status: active\nDefault: deny (incoming)\n--\n22/tcp LIMIT IN Anywhere\n"}}, ask(22), hostV4, false, 0, false)
	wantState(t, l, StateOpen)
	wantContains(t, l.Summary, "LIMIT rule")
}

func TestUfwDecideRefusesToGuess(t *testing.T) {
	app, err := parseUfwStatus(fixture(t, "ufw_app_profile.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// An application profile ALLOW might cover port 4000, and the default would
	// deny it: the answer depends on a rule this tool cannot read.
	if d := ufwDecide(app, ask(4000), hostV4); d.Outcome != "undecidable" {
		t.Errorf("outcome = %q, want undecidable", d.Outcome)
	}
	// It cannot change an outcome that is "allow" anyway.
	if d := ufwDecide(app, ask(8096), hostV4); d.Outcome != "allow" {
		t.Errorf("outcome = %q (%s), want allow", d.Outcome, d.Why)
	}

	// No default policy shown and no matching rule: not decidable.
	noDefault := ufwStatus{Active: true}
	if d := ufwDecide(noDefault, ask(22), hostV4); d.Outcome != "undecidable" {
		t.Errorf("outcome = %q, want undecidable", d.Outcome)
	}

	// A line that does not look like a rule at all stays in play.
	odd := ufwStatus{Active: true, DefaultIn: "allow", Rules: []ufwRule{parseUfwRule("something unexpected here")}}
	if d := ufwDecide(odd, ask(22), hostV4); d.Outcome != "undecidable" {
		t.Errorf("outcome = %q, want undecidable", d.Outcome)
	}

	// A destination-specific deny cannot be evaluated without this host's address.
	st, _ := parseUfwStatus("Status: active\nDefault: allow (incoming)\n--\n192.0.2.10 22/tcp DENY IN Anywhere\n")
	if d := ufwDecide(st, ask(22), netip.Addr{}); d.Outcome != "undecidable" {
		t.Errorf("outcome = %q, want undecidable", d.Outcome)
	}
}

func TestTsAcceptsFirst(t *testing.T) {
	tsChain := cmdResult{Out: fixture(t, "iptables_ts_input.txt")}
	failed := cmdResult{Out: "iptables: Permission denied (you must be root)", Err: errExit1}

	cases := []struct {
		name         string
		input, chain cmdResult
		bypass, sure bool
	}{
		{"Tailscale's chain first", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, tsChain, true, true},
		{"Tailscale's chain first, in the order 1.106 writes it", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, cmdResult{Out: fixture(t, "iptables_ts_input_1.106.txt")}, true, true},
		// ufw's chains ahead of Tailscale's: what they do to the packet first is
		// not worked out, so nothing is certified either way.
		{"ufw's chains first", cmdResult{Out: fixture(t, "iptables_input_ufw_first.txt")}, tsChain, false, false},
		{"another rule ahead of the Tailscale jump", cmdResult{Out: "-P INPUT DROP\n-A INPUT -i tailscale0 -j DROP\n-A INPUT -j ts-input\n-A INPUT -j ufw-before-input\n"}, tsChain, false, false},
		{"a ufw logging chain ahead of the Tailscale jump", cmdResult{Out: "-P INPUT DROP\n-A INPUT -j ufw-before-logging-input\n-A INPUT -j ts-input\n-A INPUT -j ufw-before-input\n"}, tsChain, false, false},
		{"listing without ufw's chains", cmdResult{Out: "-P INPUT ACCEPT\n-A INPUT -j ts-input\n"}, tsChain, false, false},
		{"empty listing", cmdResult{Out: ""}, tsChain, false, false},
		{"listing that is not iptables output", cmdResult{Out: "Chain INPUT (policy DROP)\ntarget prot opt source destination\n"}, tsChain, false, false},
		{"ts-input listing that is not iptables output", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, cmdResult{Out: "iptables: No chain/target/match by that name.\n"}, false, false},
		{"no Tailscale chain", cmdResult{Out: fixture(t, "iptables_input_no_ts.txt")}, tsChain, false, true},
		{"INPUT unreadable", failed, tsChain, false, false},
		{"ts-input unreadable", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, failed, false, false},
		{"iptables missing", cmdResult{NotFound: true}, tsChain, false, false},
		{"unexpected rule before the accept", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, cmdResult{Out: fixture(t, "iptables_ts_input_unexpected.txt")}, false, false},
		{"chain without an accept", cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, cmdResult{Out: "-N ts-input\n"}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bypass, sure, why := tsAcceptsFirst(c.input, c.chain, "tailscale0")
			if bypass != c.bypass || sure != c.sure {
				t.Errorf("bypass = %v, verified = %v (%s); want %v, %v", bypass, sure, why, c.bypass, c.sure)
			}
			if why == "" {
				t.Error("no explanation given")
			}
		})
	}

	// The interface name is part of the match.
	if bypass, _, _ := tsAcceptsFirst(cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}, tsChain, "ts1"); bypass {
		t.Error("an accept for tailscale0 must not count for another interface")
	}
}

func TestUfwLayer(t *testing.T) {
	read := func(name string) cmdResult { return cmdResult{Out: fixture(t, name)} }
	tsFirst := read("iptables_input_ts_first.txt")
	ufwFirst := read("iptables_input_ufw_first.txt")
	noTS := read("iptables_input_no_ts.txt")
	tsChain := read("iptables_ts_input.txt")
	unreadable := cmdResult{Out: "iptables: Permission denied", Err: errExit1}
	notRoot := cmdResult{Out: fixture(t, "ufw_not_root.txt"), Err: errExit1}
	active := read("ufw_active.txt")

	cases := []struct {
		name            string
		in              ufwInput
		port            int
		from            netip.Addr
		dockerPublishes bool
		want            State
		says            string
	}{
		{"unknown when unprivileged", ufwInput{Status: notRoot}, 8096, clientV4, false, StateUnknown, "could not be read"},
		{"ufw fails for another reason", ufwInput{Status: cmdResult{Out: "ERROR: problem running ufw-init", Err: errExit1}}, 8096, clientV4, false, StateUnknown, ""},
		{"status output not understood", ufwInput{Status: cmdResult{Out: "Zustand: aktiv\n"}}, 8096, clientV4, false, StateUnknown, ""},
		{"Docker-published port bypasses ufw", ufwInput{Status: notRoot}, 7000, clientV4, true, StateNotApplicable, "bypass ufw"},
		{"ufw not installed", ufwInput{Status: cmdResult{NotFound: true}}, 8096, clientV4, false, StateNotApplicable, "not installed"},
		{"ufw inactive", ufwInput{Status: read("ufw_inactive.txt")}, 8096, clientV4, false, StateNotApplicable, "inactive"},

		{"allow: rule on the Tailscale interface", ufwInput{Status: active, IptInput: ufwFirst, IptTS: tsChain}, 8096, clientV4, false, StateOpen, "8096/tcp on tailscale0"},
		{"allow: default policy", ufwInput{Status: read("ufw_allow_default.txt"), IptInput: noTS}, 8096, clientV4, false, StateOpen, "default incoming policy: allow"},
		{"allow needs no ruleset read", ufwInput{Status: active, IptInput: unreadable, IptTS: unreadable}, 22, clientV4, false, StateOpen, ""},

		{"deny: explicit rule, ufw sees the traffic", ufwInput{Status: active, IptInput: noTS, IptTS: tsChain}, 9000, clientV4, false, StateBlocked, "9000/tcp DENY IN Anywhere"},
		{"deny, ufw's chains ahead of Tailscale's: not worked out", ufwInput{Status: active, IptInput: ufwFirst, IptTS: tsChain}, 9000, clientV4, false, StateUnknown, "could not be confirmed"},
		{"status neither active nor inactive", ufwInput{Status: cmdResult{Out: "Status: pending\n"}}, 8096, clientV4, false, StateUnknown, ""},
		{"deny: default policy, no Tailscale chain", ufwInput{Status: active, IptInput: noTS, IptTS: tsChain}, 4000, clientV4, false, StateBlocked, "default incoming policy is deny"},
		{"deny, but Tailscale accepts first", ufwInput{Status: active, IptInput: tsFirst, IptTS: tsChain}, 9000, clientV4, false, StateNotApplicable, "before ufw sees it"},
		{"deny, ruleset unreadable", ufwInput{Status: active, IptInput: unreadable, IptTS: unreadable}, 9000, clientV4, false, StateUnknown, "could not be confirmed"},
		{"deny, Tailscale chain not recognised", ufwInput{Status: active, IptInput: tsFirst, IptTS: read("iptables_ts_input_unexpected.txt")}, 9000, clientV4, false, StateUnknown, ""},
		{"deny for an IPv6 peer: ip6tables is not read", ufwInput{Status: active, IptInput: tsFirst, IptTS: tsChain}, 443, clientV6, false, StateUnknown, ""},

		{"undecidable: source-dependent rule, no peer", ufwInput{Status: active, IptInput: ufwFirst, IptTS: tsChain}, 7443, netip.Addr{}, false, StateUnknown, "could not be decided"},
		{"undecidable, but Tailscale accepts first", ufwInput{Status: active, IptInput: tsFirst, IptTS: tsChain}, 7443, netip.Addr{}, false, StateNotApplicable, ""},
		{"undecidable: application profile", ufwInput{Status: read("ufw_app_profile.txt"), IptInput: ufwFirst, IptTS: tsChain}, 4000, clientV4, false, StateUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := ask(c.port)
			q.From = c.from
			target := hostV4
			if q.wantV6() {
				target = hostV6
			}
			l := evalUfw(c.in, q, target, c.dockerPublishes, netfilterOn, true)
			wantState(t, l, c.want)
			wantContains(t, l.Summary+" "+l.Reason, c.says)
		})
	}
}

func TestUfwFixes(t *testing.T) {
	read := func(name string) cmdResult { return cmdResult{Out: fixture(t, name)} }
	in := ufwInput{Status: read("ufw_active.txt"), IptInput: read("iptables_input_no_ts.txt"), IptTS: read("iptables_ts_input.txt")}

	// Blocked by the default policy: a plain allow is enough.
	l := evalUfw(in, ask(4000), hostV4, false, 0, false)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "sudo ufw allow in on tailscale0 from 100.64.0.2 to 100.64.0.1 port 4000 proto tcp")

	// Blocked by an explicit deny: the allow has to go in front of it.
	l = evalUfw(in, ask(9000), hostV4, false, 0, false)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "sudo ufw insert 1 allow in on tailscale0 from 100.64.0.2 to 100.64.0.1 port 9000 proto tcp")
}

func TestUfwUnprivilegedHint(t *testing.T) {
	in := ufwInput{Status: cmdResult{Out: fixture(t, "ufw_not_root.txt"), Err: errors.New("exit status 1")}}

	l := evalUfw(in, ask(8096), hostV4, false, netfilterOn, true)
	wantState(t, l, StateUnknown)
	wantContains(t, l.Reason, "You need to be root")
	wantContains(t, l.Resolve, "sudo reachcheck host 8096")
	if !strings.Contains(strings.Join(l.Details, "\n"), "Hint, not a result") {
		t.Errorf("expected the netfilter-mode hint, labelled as a hint: %v", l.Details)
	}

	// The hint is only given when the mode is actually known to be on.
	for _, c := range []struct {
		mode  int
		known bool
	}{{0, true}, {1, true}, {netfilterOn, false}} {
		l = evalUfw(in, ask(8096), hostV4, false, c.mode, c.known)
		wantState(t, l, StateUnknown)
		if len(l.Details) != 0 {
			t.Errorf("mode %d known=%v: unexpected hint %v", c.mode, c.known, l.Details)
		}
	}
}
