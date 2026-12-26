package main

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Regression tests for what the third review found, before the 1.0.2 release
// (EVIDENCE.md, section 7).

// ufwSays is a host with the given incoming policy and one ufw rule, whose
// traffic no chain of Tailscale's takes first.
func ufwSays(t *testing.T, incoming, rule string) ufwInput {
	t.Helper()
	return ufwInput{
		Status: cmdResult{Out: "Status: active\nLogging: on (low)\nDefault: " + incoming + " (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\n" +
			"To                         Action      From\n--                         ------      ----\n" + rule + "\n"},
		IptInput: cmdResult{Out: fixture(t, "iptables_input_no_ts.txt")},
	}
}

// A rule that names no protocol lets in TCP and UDP, and the suggested one named
// none.
func TestThirdReviewACLFixNamesTheProtocol(t *testing.T) {
	q := ask(9000)
	for _, proto := range []string{"tcp", "udp"} {
		q.Proto = proto
		l := evalFilter(tsGood(t), q, hostV4)
		wantState(t, l, StateBlocked)
		wantContains(t, l.Fix, `{"action": "accept", "proto": "`+proto+`", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]}`)
	}
}

// The suggested ufw rule let in every device on the Tailscale interface, not
// the one that was asked about.
func TestThirdReviewUfwFixIsForThePeerAskedAbout(t *testing.T) {
	byDefault, byRule := ufwSays(t, "deny", "22/tcp ALLOW IN Anywhere"), ufwSays(t, "deny", "4000/tcp DENY IN Anywhere")

	l := evalUfw(byDefault, ask(4000), hostV4, false, 0, true)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, `sudo ufw allow in on tailscale0 from 100.64.0.2 to any port 4000 proto tcp (for every device your ACL lets in, leave out "from 100.64.0.2")`)
	l = evalUfw(byRule, ask(4000), hostV4, false, 0, true)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "sudo ufw insert 1 allow in on tailscale0 from 100.64.0.2 to any port 4000 proto tcp (")

	// With nobody named there is only the wide rule, and the fix says it is wide.
	q := ask(4000)
	q.From = netip.Addr{}
	l = evalUfw(byDefault, q, hostV4, false, 0, true)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "sudo ufw allow in on tailscale0 to any port 4000 proto tcp (this lets in every device your ACL lets in")
}

// A host whose report arrived with an exit status that does not go with it was
// treated as one that could not be asked. --dial then went to another machine,
// and its answer came out as reachable, exit 0, for a port the host had just
// called blocked.
func TestThirdReviewReportWithAWrongExitStatusDoesNotFallBackToDial(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("testdata", "golden_host_acl_blocked.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := testCfg
	cfg.DialAddr = "100.64.0.9"
	for _, exit := range []int{0, 64, 126, 127, 130, 255} {
		wrapper := func(string, string, []string) ([]byte, int, string) { return interpretRemote(report, "", exit) }
		r := buildCheckReport(cfg, ask(9000), wrapper, neverDial(t))
		wantVerdict(t, r, ResultUndetermined)
		if r.Dial.State != DialNotRun || r.Verdict.ExitCode != ExitUndetermined || len(r.Verdict.UnknownLayers) != 4 {
			t.Errorf("exit %d: dial %q, exit %d, unknown %v", exit, r.Dial.State, r.Verdict.ExitCode, r.Verdict.UnknownLayers)
		}
		wantContains(t, r.Layers[0].Summary, "the host answered")
		wantContains(t, r.Layers[0].Reason, "exited "+itoa(exit))
	}
}

// ufw takes "tailscale+" for every interface whose name starts that way. Such a
// rule was compared letter by letter, and a deny was passed over.
func TestThirdReviewUfwInterfaceWildcard(t *testing.T) {
	l := evalUfw(ufwSays(t, "allow", "8080/tcp on tailscale+     DENY IN     Anywhere"), ask(8080), hostV4, false, 0, true)
	wantState(t, l, StateBlocked)

	for rule, want := range map[string]bool{
		"": true, "tailscale0": true, "tailscale+": true, "tail+": true, "+": true, "tailscale0+": true,
		"eth+": false, "tailscale1": false, "tailscale01+": false, "tailscale": false,
	} {
		if ifaceCovers(rule, "tailscale0") != want {
			t.Errorf("a rule on %q covers tailscale0: got %v", rule, !want)
		}
	}
}

// ufw leaves out "(v6)" where an address already shows the family. Such a rule
// was read as an IPv4 one, and a deny for an IPv6 peer was passed over.
func TestThirdReviewUfwFamilyFromAddresses(t *testing.T) {
	v6 := ask(8080)
	v6.From = clientV6
	for _, rule := range []string{
		"8080/tcp                   DENY IN     fd7a:115c:a1e0::2",
		"fd7a:115c:a1e0::1 8080/tcp DENY IN     Anywhere",
		"8080/tcp                   DENY IN     fd7a:115c:a1e0::/48",
	} {
		in := ufwSays(t, "allow", rule)
		wantState(t, evalUfw(in, v6, hostV6, false, 0, true), StateUnknown) // ip6tables is not read, so not "blocked"
		wantState(t, evalUfw(in, ask(8080), hostV4, false, 0, true), StateOpen)
	}
}

// Docker forwards IPv6 past ufw only to a container that has an IPv6 address.
// On its default network none has, and a proxy on the host answers instead, which
// ufw does see. The layer said "not in the path" for both.
func TestThirdReviewDockerDoesNotRuleOutUfwForIPv6(t *testing.T) {
	in := asRoot(t, "ufw_active.txt", "iptables_input_no_ts.txt")
	in.Docker.Body = []byte(`[{"Names":["/web"],"State":"running","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8500,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8500,"Type":"tcp"}]}]`)

	wantState(t, layerNamed(t, buildHostReport(in, ask(8500)), LayerUfw), StateNotApplicable)

	q := ask(8500)
	q.From = clientV6
	r := buildHostReport(in, q)
	ufw := layerNamed(t, r, LayerUfw)
	wantState(t, ufw, StateUnknown)
	wantContains(t, ufw.Reason, "a proxy on the host, which ufw does see")

	// A ufw that is off is still not in the path.
	in.Ufw.Status = cmdResult{Out: fixture(t, "ufw_inactive.txt")}
	wantState(t, layerNamed(t, buildHostReport(in, q), LayerUfw), StateNotApplicable)
}

// Two cases in which the rules tailscaled holds are not what decides.
func TestThirdReviewFilterIsNotAlwaysTheLastWord(t *testing.T) {
	// The filter accepts port 22 from this peer. Tailscale does not let it
	// start a connection all the same.
	in := tsGood(t)
	in.Quarantined = []netip.Prefix{netip.PrefixFrom(clientV4, 32), netip.PrefixFrom(clientV6, 128)}
	l := evalFilter(in, ask(22), hostV4)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Summary, "quarantines 100.64.0.2")
	wantContains(t, l.Fix, "No ACL rule changes this")
	q := ask(8080)
	q.From = otherV4
	wantState(t, evalFilter(in, q, hostV4), StateOpen)

	// Tailscale has thrown the filter away and refuses everything.
	in = tsGood(t)
	in.Status = ok(`{"BackendState":"Running","Health":["The coordination server sent an invalid packet filter permitting traffic to unlocked nodes; rejecting all packets for safety"],"Self":{"TailscaleIPs":["100.64.0.1"]}}`)
	l = evalFilter(in, ask(22), hostV4)
	wantState(t, l, StateUnknown)
	wantContains(t, l.Reason, "rejecting all packets for safety")
}

// The quarantined peers come with the filter, in the same answer.
func TestThirdReviewReadsQuarantinedPeers(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Unix sockets are not available here: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"PacketFilter":[],"Peers":[{"ID":1,"Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"IsJailed":true},{"ID":2,"Addresses":["100.64.0.3/32"]}]}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	_, quarantined := readFilter(sock)
	if len(quarantined) != 2 || quarantined[0] != netip.PrefixFrom(clientV4, 32) || quarantined[1] != netip.PrefixFrom(clientV6, 128) {
		t.Errorf("quarantined = %v", quarantined)
	}
}

// An older reachcheck on the host kept answering, with the mistakes that had been
// fixed, after the client had been updated.
func TestThirdReviewHostMustRunTheSameVersion(t *testing.T) {
	for theirs, says := range map[string]string{"": "older than 1.0.2", "0.9.9": "0.9.9"} {
		r := buildCheckReport(testCfg, ask(22), tampered(t, unprivileged(t), func(r *Report) { r.Host.Version = theirs }), neverDial(t))
		wantVerdict(t, r, ResultUndetermined)
		wantContains(t, r.Layers[0].Reason, "the host's reachcheck is "+says)
		wantContains(t, r.Layers[0].Reason, "install the same build on both")
	}
}

// A failed attempt from another address than the peer's was held against layers
// that had been evaluated for that peer.
func TestThirdReviewFailureFromAnotherAddressIsNotCounted(t *testing.T) {
	root := asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt")
	for _, state := range []string{DialTimeout, DialRefused} {
		r := buildCheckReport(testCfg, ask(22), hostSays(t, root, nil), dialSays(state, "192.0.2.50", nil))
		if r.Dial.State != DialError {
			t.Errorf("%s from another address: dial state = %q", state, r.Dial.State)
		}
		wantContains(t, r.Dial.Summary, "says nothing about that peer")
		wantVerdict(t, r, ResultOpenUnconfirmed)

		// This machine's Tailscale address was not detected and nobody was named.
		q := ask(22)
		q.From = netip.Addr{}
		r = buildCheckReport(testCfg, q, hostSays(t, root, nil), dialSays(state, "192.0.2.50", nil))
		if r.Dial.State != DialError {
			t.Errorf("%s with no peer named: dial state = %q", state, r.Dial.State)
		}
		wantContains(t, r.Dial.Summary, "Is Tailscale running on this machine?")
	}
}

// The source of a failed attempt is worked out, since there is no connection to
// read it from.
func TestThirdReviewFailedDialKnowsItsSource(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen on loopback:", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if d := dialTCP(addr, testCfg.Timeout); d.State == DialConnected || d.LocalAddr != "127.0.0.1" {
		t.Errorf("dial to a closed port: %+v", d)
	}
	if got := sourceFor("not an address"); got != "" {
		t.Errorf("source for nonsense = %q", got)
	}
}
