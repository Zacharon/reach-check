package main

import (
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression tests for the second review, which checked the repairs made
// after the first (EVIDENCE.md, section 4, "Second review").

func neverDial(t *testing.T) dialFunc {
	return func(string, time.Duration) Dial {
		t.Helper()
		t.Fatal("no connection should have been attempted")
		return Dial{}
	}
}

// A host report that was rejected must not open the way to --dial. The host
// did answer; what it said was thrown away, and nothing ties the --dial
// address to it. This path returned "reachable", exit 0.
func TestRecheckRejectedReportDoesNotFallBackToDial(t *testing.T) {
	cfg := testCfg
	cfg.DialAddr = "100.64.0.9"
	anotherPort := tampered(t, unprivileged(t), func(r *Report) { r.Port = 443 })

	r := buildCheckReport(cfg, ask(9000), anotherPort, neverDial(t))
	if r.Dial.State != DialNotRun {
		t.Fatalf("dial state = %q, want not_run", r.Dial.State)
	}
	wantContains(t, r.Dial.Summary, "could not be used")
	wantVerdict(t, r, ResultUndetermined)
	if r.Verdict.ExitCode != ExitUndetermined || len(r.Verdict.UnknownLayers) != 4 {
		t.Errorf("exit %d, unknown %v", r.Verdict.ExitCode, r.Verdict.UnknownLayers)
	}
}

// With no peer the layers were evaluated for, a connection cannot be tied to
// them, whatever address it left from.
func TestRecheckConnectionWithoutAPeerIsNotCounted(t *testing.T) {
	q := ask(22)
	q.From = netip.Addr{}
	root := asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt")

	for _, source := range []string{"192.0.2.50", clientV4.String(), ""} {
		r := buildCheckReport(testCfg, q, hostSays(t, root, nil), dialSays(DialConnected, source, nil))
		if r.From != "" {
			t.Fatalf("the report names a peer (%q) that was never given", r.From)
		}
		if r.Dial.State != DialMismatch {
			t.Errorf("source %q: dial state = %q, want mismatch", source, r.Dial.State)
		}
		if r.Verdict.Result == ResultReachable || r.Verdict.ExitCode == 0 {
			t.Errorf("source %q: %s, exit %d, for a connection tied to no peer", source, r.Verdict.Result, r.Verdict.ExitCode)
		}
		wantContains(t, r.Dial.Summary, "--from")
	}

	// The same holds when the host could not be asked and --dial is used.
	cfg := testCfg
	cfg.DialAddr = "100.64.0.1"
	sshDown := func(string, string, []string) ([]byte, int, string) { return nil, 255, "ssh failed" }
	r := buildCheckReport(cfg, q, sshDown, dialSays(DialConnected, "192.0.2.50", nil))
	if r.Verdict.Result == ResultReachable || r.Verdict.ExitCode == 0 {
		t.Errorf("%s, exit %d, for a --dial connection tied to no peer", r.Verdict.Result, r.Verdict.ExitCode)
	}
}

// More things a host report must not say.
func TestRecheckHostReportMustBeConsistent(t *testing.T) {
	good := unprivileged(t)
	cases := map[string]func(*Report){
		"a fix on a layer that is not blocked":       func(r *Report) { r.Layers[0].Fix = "sudo something" },
		"a fix on an unknown layer":                  func(r *Report) { r.Layers[2].Fix = "sudo something" },
		"a verdict its layers do not give":           func(r *Report) { r.Verdict.Result = ResultBlocked },
		"a verdict of reachable":                     func(r *Report) { r.Verdict.Result = ResultReachable },
		"no address to dial although one is listed":  func(r *Report) { r.Host.DialTarget = "" },
		"an address list with a non-Tailscale entry": func(r *Report) { r.Host.TailscaleIPs = append(r.Host.TailscaleIPs, "192.0.2.10") },
		"an address list with a non-address entry":   func(r *Report) { r.Host.TailscaleIPs = append(r.Host.TailscaleIPs, "myhost") },
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			r := buildCheckReport(testCfg, ask(22), tampered(t, good, alter), neverDial(t))
			for _, l := range r.Layers {
				wantState(t, l, StateUnknown)
			}
			wantVerdict(t, r, ResultUndetermined)
		})
	}

	// In a disagreement no layer prints a fix, including one the host should
	// never have sent: such a report is rejected before it gets that far.
	root := asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt")
	stray := tampered(t, root, func(r *Report) { r.Layers[0].Fix = "restart everything" })
	r := buildCheckReport(testCfg, ask(9000), stray, neverDial(t))
	var text strings.Builder
	if err := renderText(&text, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "restart everything") {
		t.Errorf("a fix from a rejected report was printed:\n%s", text.String())
	}
}

// A failed connection fits a block. It does not prove the layer is the cause,
// and the note has to say so.
func TestRecheckFailedDialIsNotCalledProof(t *testing.T) {
	r := buildCheckReport(testCfg, ask(9000), hostSays(t, unprivileged(t), nil), fromClient(DialTimeout))
	wantVerdict(t, r, ResultBlocked)
	wantContains(t, strings.Join(r.Verdict.Notes, "\n"), "does not by itself prove")
}

func TestRecheckDockerDoesNotGuess(t *testing.T) {
	// "::" for an IPv4 question may or may not take IPv4. A host socket on the
	// address does not settle that: if the publication covers it, Docker's NAT
	// takes the traffic either way.
	v6pub := dockerInput{Body: []byte(`[{"Names":["/v6"],"State":"running","Ports":[{"IP":"::","PrivatePort":80,"PublicPort":8081,"Type":"tcp"}]}]`)}
	wantState(t, evalDocker(v6pub, ask(8081), hostV4, true), StateUnknown)

	// A port entry without its container port or its protocol is not a
	// complete answer.
	for name, body := range map[string]string{
		"no container port": `[{"Names":["/x"],"State":"running","Ports":[{"IP":"0.0.0.0","PublicPort":7000,"Type":"tcp"}]}]`,
		"no protocol":       `[{"Names":["/x"],"State":"running","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":7000}]}]`,
		"unknown protocol":  `[{"Names":["/x"],"State":"running","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":7000,"Type":"carrier pigeon"}]}]`,
		"port out of range": `[{"Names":["/x"],"State":"running","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":700000,"Type":"tcp"}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			wantState(t, evalDocker(dockerInput{Body: []byte(body)}, ask(7000), hostV4, false), StateUnknown)
		})
	}
}

// A publication that does not reach the Tailscale address is a block only if
// nothing else serves the port there. When the sockets could not be read,
// that is not known, and Docker must not be named as the blocker.
func TestRecheckDockerIsNotBlamedWhenSocketsAreUnread(t *testing.T) {
	in := unprivileged(t)
	in.SS = cmdResult{Out: "ss: permission denied", Err: errExit1}
	r := buildHostReport(in, ask(7001)) // published on loopback only
	docker := layerNamed(t, r, LayerDocker)
	wantState(t, docker, StateUnknown)
	wantContains(t, docker.Summary, "has not been shown to be what blocks")
	// (This port is also absent from the fixture's packet filter, so the
	// verdict is a block there. The point is that it is not a block at Docker.)
	if r.Verdict.BlockingLayer == LayerDocker || strings.Contains(strings.Join(r.Verdict.Notes, "\n"), "Docker publishing. Container") {
		t.Errorf("Docker is named as blocking with the sockets unread: %+v", r.Verdict)
	}

	// The same when the Tailscale address is unknown and a socket is bound to
	// one specific address that might be it.
	in = unprivileged(t)
	down := apiResult{Err: errExit1}
	in.TS = tsInput{Status: down, Prefs: down, Matches: down}
	in.SS = cmdResult{Out: "LISTEN 0 4096 100.64.0.1:7001 0.0.0.0:*\n"}
	wantState(t, layerNamed(t, buildHostReport(in, ask(7001)), LayerDocker), StateUnknown)

	// With the sockets read and nothing else serving the port, it is a block,
	// and ufw does not claim a bypass that is not happening.
	in = unprivileged(t)
	in.SS = cmdResult{Out: "LISTEN 0 4096 127.0.0.1:7001 0.0.0.0:*\n"}
	r = buildHostReport(in, ask(7001))
	wantState(t, layerNamed(t, r, LayerDocker), StateBlocked)
	ufw := layerNamed(t, r, LayerUfw)
	wantState(t, ufw, StateNotApplicable)
	wantContains(t, ufw.Summary, "Not evaluated as a blocker")
	if strings.Contains(ufw.Summary, "bypass") {
		t.Errorf("ufw claims a bypass for a publication that does not reach the address: %s", ufw.Summary)
	}
}

func TestRecheckListenerReadsStateAndPeer(t *testing.T) {
	none := Layer{Name: LayerDocker, State: StateNotApplicable}
	for name, line := range map[string]string{
		"peer is not a wildcard":       "LISTEN 0 4096 0.0.0.0:22 garbage:*",
		"peer is a real address":       "LISTEN 0 4096 0.0.0.0:22 192.0.2.7:*",
		"a UDP row in a TCP listing":   "udp UNCONN 0 0 0.0.0.0:22 0.0.0.0:*",
		"a UDP state in a TCP listing": "UNCONN 0 0 0.0.0.0:22 0.0.0.0:*",
		"peer with an empty interface": "LISTEN 0 4096 0.0.0.0:22 0.0.0.0%:*",
		"peer with an odd interface":   "LISTEN 0 4096 0.0.0.0:22 0.0.0.0%a/b:*",
		"a TCP netid with a UDP state": "tcp UNCONN 0 0 0.0.0.0:22 0.0.0.0:*",
		"peer without the port column": "LISTEN 0 4096 0.0.0.0:22 0.0.0.0",
	} {
		t.Run(name, func(t *testing.T) {
			wantState(t, evalListener(line+"\n", nil, ask(22), hostV4, none, nil), StateUnknown)
		})
	}

	// And the other way round: a TCP row in a UDP listing.
	udp := ask(53)
	udp.Proto = "udp"
	wantState(t, evalListener("LISTEN 0 4096 0.0.0.0:53 0.0.0.0:*\n", nil, udp, hostV4, none, nil), StateUnknown)
	wantState(t, evalListener("UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n", nil, udp, hostV4, none, nil), StateOpen)
}

// A socket on the right address and the wrong interface needs its interface
// binding changed. Telling the reader to change the address would point at a
// setting that is already correct.
func TestRecheckListenerFixNamesTheInterface(t *testing.T) {
	none := Layer{Name: LayerDocker, State: StateNotApplicable}
	for _, line := range []string{
		"LISTEN 0 4096 100.64.0.1%eth0:22 0.0.0.0:*",
		"LISTEN 0 4096 0.0.0.0%eth0:22 0.0.0.0:*",
	} {
		l := evalListener(line+"\n", nil, ask(22), hostV4, none, nil)
		wantState(t, l, StateBlocked)
		wantContains(t, l.Summary, "bound to interface eth0")
		wantContains(t, l.Fix, "eth0")
		wantContains(t, l.Fix, "tailscale0")
		if strings.Contains(l.Fix, "Make the service listen on") {
			t.Errorf("the fix still tells the reader to change the address: %s", l.Fix)
		}
	}
}

func TestRecheckChainLayoutIsReadByWholeWords(t *testing.T) {
	tsChain := cmdResult{Out: fixture(t, "iptables_ts_input.txt")}
	tsFirst := cmdResult{Out: fixture(t, "iptables_input_ts_first.txt")}
	cases := []struct {
		name         string
		input, chain cmdResult
	}{
		// Only some packets take a conditional jump. Reading it as "no jump"
		// certified that ufw sees the traffic.
		{"a conditional jump to ts-input", cmdResult{Out: "-P INPUT DROP\n-A INPUT -i tailscale0 -j ts-input\n-A INPUT -j ufw-before-input\n"}, tsChain},
		{"a conditional jump after a plain one", cmdResult{Out: "-P INPUT DROP\n-A INPUT -j ts-input\n-A INPUT -p tcp -j ts-input\n-A INPUT -j ufw-before-input\n"}, tsChain},
		// The text of a comment is not a chain name.
		{"a ufw chain named only in a comment", cmdResult{Out: "-P INPUT ACCEPT\n-A INPUT -j ts-input\n-A INPUT -m comment --comment \"-j ufw-before-input\" -j ACCEPT\n"}, tsChain},
		{"a comment in INPUT beside real ufw chains", cmdResult{Out: "-P INPUT DROP\n-A INPUT -m comment --comment \"-j ts-input\" -j DROP\n-A INPUT -j ufw-before-input\n"}, tsChain},
		{"a rule with no target", cmdResult{Out: "-P INPUT DROP\n-A INPUT -i tailscale0\n-A INPUT -j ufw-before-input\n"}, tsChain},
		// Nor is it an interface match.
		{"a drop whose comment mentions loopback", tsFirst, cmdResult{Out: "-N ts-input\n-A ts-input -m comment --comment \"-i lo \" -j DROP\n-A ts-input -i tailscale0 -j ACCEPT\n"}},
		{"a drop whose comment mentions the interface", tsFirst, cmdResult{Out: "-N ts-input\n-A ts-input -m comment --comment \"! -i tailscale0 \" -j DROP\n-A ts-input -i tailscale0 -j ACCEPT\n"}},
		{"a drop for everything but loopback", tsFirst, cmdResult{Out: "-N ts-input\n-A ts-input ! -i lo -j DROP\n-A ts-input -i tailscale0 -j ACCEPT\n"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bypass, verified, why := tsAcceptsFirst(c.input, c.chain, "tailscale0")
			if bypass || verified {
				t.Errorf("bypass = %v, verified = %v (%s); want neither", bypass, verified, why)
			}
		})
	}

	// End to end: with ufw denying and the jump conditional, ufw is unknown,
	// not the blocker.
	in := ufwInput{
		Status:   cmdResult{Out: fixture(t, "ufw_active.txt")},
		IptInput: cases[0].input,
		IptTS:    tsChain,
	}
	wantState(t, evalUfw(in, ask(9000), hostV4, false, 0, false), StateUnknown)
}

func TestRecheckFilterRejectsANullProtocol(t *testing.T) {
	in := tsGood(t)
	for name, body := range map[string]string{
		"null":         `[{"IPProto":[null],"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":22,"Last":22}}]}]`,
		"out of range": `[{"IPProto":[6000],"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":22,"Last":22}}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			in.Matches = ok(body)
			wantState(t, evalFilter(in, ask(22), hostV4), StateUnknown)
		})
	}
}

// The root re-run has to ask the same question, interface included.
func TestRecheckSudoCommandKeepsTheQuestion(t *testing.T) {
	q := ask(8096)
	if got := sudoCommand("/home/u/reachcheck", q); got != "sudo /home/u/reachcheck host 8096 --proto tcp --from 100.64.0.2" {
		t.Errorf("sudo command = %q", got)
	}
	q.Iface = "ts1"
	wantContains(t, sudoCommand("reachcheck", q), " --iface ts1")
}

// ssh must not prompt, and must not rewrite the known-hosts file.
func TestRecheckSSHOptions(t *testing.T) {
	args := sshArgs("myhost", "'reachcheck/reachcheck' 'host'")
	joined := strings.Join(args, " ")
	for _, want := range []string{"-o BatchMode=yes", "-o UpdateHostKeys=no", "-o ConnectTimeout=10"} {
		wantContains(t, joined, want)
	}
	n := len(args)
	if n < 3 || args[n-3] != "--" || args[n-2] != "myhost" {
		t.Errorf("the target is not protected by \"--\": %v", args)
	}
}

// A redirect from a local API is not an answer. It is returned as it is, so
// the caller sees a status that is not 200.
func TestRecheckLocalAPIDoesNotFollowRedirects(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Unix sockets are not available here: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusFound) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) })
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	r := unixGet(sock, "http://local/a")
	if r.Code != http.StatusFound || r.problem() == "" {
		t.Errorf("code %d, problem %q: a redirect was followed or accepted", r.Code, r.problem())
	}
	if direct := unixGet(sock, "http://local/b"); direct.problem() != "" {
		t.Errorf("the direct request failed: %s", direct.problem())
	}
}
