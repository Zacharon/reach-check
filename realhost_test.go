package main

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Regression tests for what the first runs against a real host in CI turned up
// (EVIDENCE.md, section 6).

// `ufw status verbose` prints a rule made from an application profile as its
// ports followed by the profile's name. The parser knew only the bare name,
// which that command never prints, so on any host set up with `ufw allow
// OpenSSH` a port that ufw really blocked came out as unknown.
func TestRealHostUfwApplicationProfile(t *testing.T) {
	status := cmdResult{Out: fixture(t, "ufw_app_profile_verbose.txt")}
	st, err := parseUfwStatus(status.Out)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Rules) != 7 {
		t.Fatalf("parsed %d rules, want 7", len(st.Rules))
	}
	for _, r := range st.Rules {
		if r.Unparsed || r.Proto != "tcp" || len(r.Ports) == 0 {
			t.Errorf("rule not understood: %+v", r)
		}
	}
	if r := st.Rules[1]; !inRanges(r.Ports, 80) || !inRanges(r.Ports, 443) || inRanges(r.Ports, 22) || r.V6 {
		t.Errorf("a profile with two ports parsed as %+v", r)
	}
	if r := st.Rules[2]; r.Dst != netip.MustParsePrefix("192.0.2.10/32") || !inRanges(r.Ports, 7200) {
		t.Errorf("a profile with a destination address parsed as %+v", r)
	}
	if r := st.Rules[3]; r.Iface != "tailscale0" || !inRanges(r.Ports, 8096) {
		t.Errorf("a profile on one interface parsed as %+v", r)
	}
	for i, port := range map[int]int{4: 22, 5: 443, 6: 8096} {
		if r := st.Rules[i]; !r.V6 || !inRanges(r.Ports, port) {
			t.Errorf("an IPv6 profile rule parsed as %+v", r)
		}
	}

	// A port no rule covers is blocked, and one a profile covers is open.
	in := ufwInput{Status: status, IptInput: cmdResult{Out: fixture(t, "iptables_input_no_ts.txt")}}
	l := evalUfw(in, ask(4000), hostV4, false, netfilterOn, true)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "sudo ufw allow in on tailscale0 from 100.64.0.2 to any port 4000 proto tcp")
	l = evalUfw(in, ask(443), hostV4, false, netfilterOn, true)
	wantState(t, l, StateOpen)
	wantContains(t, l.Summary, "80,443/tcp (Nginx Full)")

	// Only a name that follows a port is dropped. Anything else in brackets
	// still makes the rule one this tool does not understand.
	for _, line := range []string{"Anywhere (OpenSSH) ALLOW IN Anywhere", "(OpenSSH) ALLOW IN Anywhere", "22/tcp (a;b) ALLOW IN Anywhere"} {
		if r := parseUfwRule(line); !r.Unparsed {
			t.Errorf("%q was read as %+v", line, r)
		}
	}
}

// Tailscale takes its chains out of the ruleset when it stops. On a host where
// it was stopped, ufw was therefore named as the blocker, with a ufw rule as the
// fix, when what had to be done was to start Tailscale.
func TestRealHostUfwIsNotBlamedWhileTailscaleIsStopped(t *testing.T) {
	stopped := ok(`{"BackendState":"Stopped","Self":{"TailscaleIPs":["100.64.0.1"]}}`)
	in := asRoot(t, "ufw_active.txt", "iptables_input_no_ts.txt")
	in.TS.Status = stopped
	r := buildHostReport(in, ask(9000))
	ufw := layerNamed(t, r, LayerUfw)
	wantState(t, ufw, StateUnknown)
	wantContains(t, ufw.Reason, "Tailscale does not report that it is running")
	wantVerdict(t, r, ResultBlocked)
	if r.Verdict.BlockingLayer != LayerFilter {
		t.Errorf("blocked at %q, want the Tailscale layer", r.Verdict.BlockingLayer)
	}
	wantContains(t, r.Verdict.Fix, "sudo tailscale up")

	// tailscaled does not answer at all: neither layer is known.
	in = asRoot(t, "ufw_active.txt", "iptables_input_no_ts.txt")
	down := apiResult{Err: errExit1}
	in.TS = tsInput{Status: down, Prefs: down, Matches: down}
	r = buildHostReport(in, ask(9000))
	wantState(t, layerNamed(t, r, LayerUfw), StateUnknown)
	wantVerdict(t, r, ResultUndetermined)

	// With a rule that cannot be evaluated on top, the order of the chains is
	// still not stated as a fact.
	in = asRoot(t, "ufw_app_profile.txt", "iptables_input_no_ts.txt")
	in.TS.Status = stopped
	ufw = layerNamed(t, buildHostReport(in, ask(4000)), LayerUfw)
	wantState(t, ufw, StateUnknown)
	if details := strings.Join(ufw.Details, "\n"); strings.Contains(details, "does not take this traffic first") {
		t.Errorf("an order that was not checked is stated as a fact: %s", details)
	}

	// Told to leave netfilter alone, Tailscale will not put a chain ahead of
	// ufw's when it starts either, so there ufw does block.
	in = asRoot(t, "ufw_active.txt", "iptables_input_no_ts.txt")
	in.TS.Status = stopped
	in.TS.Prefs = ok(`{"ShieldsUp":false,"NetfilterMode":0}`)
	wantState(t, layerNamed(t, buildHostReport(in, ask(9000)), LayerUfw), StateBlocked)
}

// The fix for an ACL block pointed at Tailscale's admin console even when the
// node belongs to another control server, whose policy is not kept there.
func TestRealHostFixNamesTheControlServer(t *testing.T) {
	in := tsGood(t)
	in.Prefs = ok(`{"ControlURL":"https://headscale.example.com","ShieldsUp":false,"NetfilterMode":2}`)
	l := evalFilter(in, ask(9000), hostV4)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "https://headscale.example.com")
	wantContains(t, l.Fix, `{"action": "accept", "proto": "tcp", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]}`)
	if strings.Contains(l.Fix, "login.tailscale.com") {
		t.Errorf("the fix sends the reader to the wrong console: %s", l.Fix)
	}

	// Tailscale's own control server goes by two names, or none.
	for _, url := range []string{"", "https://controlplane.tailscale.com", "https://login.tailscale.com"} {
		in.Prefs = ok(`{"ControlURL":"` + url + `","ShieldsUp":false}`)
		wantContains(t, evalFilter(in, ask(9000), hostV4).Fix, "Tailscale admin console, Access controls ("+aclConsole+")")
	}
}

// An entry with no protocols matches nothing: Tailscale's filter says so
// (wgengine/filter/filtertype, Match.IPProto), and on the real host a policy
// rule that named no protocol arrived with them written out, as here. It was
// read as "TCP and UDP", which could call a closed port open.
func TestRealHostEmptyProtocolListMatchesNothing(t *testing.T) {
	in := tsGood(t)
	entry := func(proto string) apiResult {
		return ok(`[{` + proto + `"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":1000,"Last":2000}}]}]`)
	}
	for _, proto := range []string{"tcp", "udp"} {
		q := ask(1500)
		q.Proto = proto
		in.Matches = entry(`"IPProto":[6,17,1,58],`)
		wantState(t, evalFilter(in, q, hostV4), StateOpen)
		in.Matches = entry(`"IPProto":[],`)
		wantState(t, evalFilter(in, q, hostV4), StateBlocked)
		// No list at all is not a shape Tailscale writes, so nothing is
		// concluded from it.
		for _, missing := range []string{`"IPProto":null,`, ``} {
			in.Matches = entry(missing)
			wantState(t, evalFilter(in, q, hostV4), StateUnknown)
		}
	}
}

// After an ACL change, Tailscale 1.100 and later enforce the new filter while
// debug-packet-filter-matches can still return the old one. The tool read that
// endpoint, so it could go on calling a port blocked after the very fix it had
// advised, and call a port open whose access had been taken away.
func TestRealHostFilterIsTheOneBeingEnforced(t *testing.T) {
	rule := func(port string) string {
		return `[{"IPProto":[6],"Srcs":["100.64.0.2/32"],"SrcCaps":null,"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":` + port + `,"Last":` + port + `}}],"Caps":[]}]`
	}
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("action") != "current-netmap" {
				t.Errorf("tailscaled was asked for %q", r.URL)
			}
			w.WriteHeader(code)
			io.WriteString(w, body)
		}
	}
	// In every case the old endpoint has a rule for port 22 only.
	cases := []struct {
		name             string
		debug            http.HandlerFunc
		port22, port9000 State
	}{
		{"1.98 and later: the netmap counts, not the old endpoint", answer(200, `{"SelfNode":{},"PacketFilter":`+rule("9000")+`,"PacketFilterRules":[]}`), StateBlocked, StateOpen},
		{"before 1.98: the request is not known, the old endpoint is current", answer(400, "unknown action \"current-netmap\"\n"), StateOpen, StateBlocked},
		{"refused", answer(403, "debug access denied\n"), StateUnknown, StateUnknown},
		{"another error", answer(400, "no netmap\n"), StateUnknown, StateUnknown},
		{"a netmap without a filter", answer(200, `{"SelfNode":{}}`), StateUnknown, StateUnknown},
		{"a null filter", answer(200, `{"PacketFilter":null}`), StateUnknown, StateUnknown},
		{"not a netmap", answer(200, `[]`), StateUnknown, StateUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "s.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Skipf("Unix sockets are not available here: %v", err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("POST /localapi/v0/debug", c.debug)
			mux.HandleFunc("GET /localapi/v0/debug-packet-filter-matches", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, rule("22")) })
			srv := &http.Server{Handler: mux}
			go srv.Serve(ln)
			defer srv.Close()

			in := tsGood(t)
			in.Matches, in.Quarantined = readFilter(sock)
			wantState(t, evalFilter(in, ask(22), hostV4), c.port22)
			wantState(t, evalFilter(in, ask(9000), hostV4), c.port9000)
		})
	}
}

// Installed on the PATH, as the README's install line does it, reachcheck was
// not found by check: it looked in one folder in the ssh user's home only.
func TestRealHostCheckFindsReachcheckOnThePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the command is for the host's POSIX shell")
	}
	home, onPath := t.TempDir(), t.TempDir()
	install := func(path, says string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho "+says+" \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// What sshd does with it: hand the line to the user's shell, at home.
	run := func(remoteBin string) string {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", remoteCommand(remoteBin, []string{"host", "8080", "it's"}))
		cmd.Dir = home
		cmd.Env = []string{"PATH=" + onPath + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}

	install(filepath.Join(onPath, "reachcheck"), "path")
	if got := run(""); got != "path host 8080 it's" {
		t.Errorf("installed on the PATH: got %q", got)
	}
	install(filepath.Join(home, remoteFolder), "home")
	if got := run(""); got != "home host 8080 it's" {
		t.Errorf("a copy in the home folder should be preferred: got %q", got)
	}
	install(filepath.Join(home, "my bin", "rc"), "named")
	if got := run("my bin/rc"); got != "named host 8080 it's" {
		t.Errorf("--remote-bin: got %q", got)
	}
}
