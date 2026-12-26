package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// hostSays returns a remoteFunc that answers the way the host's reachcheck
// would for the given inputs, and records the arguments it was called with.
func hostSays(t *testing.T, in hostInputs, gotArgs *[]string) remoteFunc {
	t.Helper()
	return func(target, remoteBin string, args []string) ([]byte, int, string) {
		if gotArgs != nil {
			*gotArgs = args
		}
		// Rebuild the question from the arguments, as the host would.
		var o options
		q, err := optionsFromArgs(&o, args)
		if err != nil {
			t.Fatalf("check passed arguments the host cannot parse: %v (%v)", err, args)
		}
		q.SudoCmd = "sudo reachcheck host " + itoa(q.Port)
		r := buildHostReport(in, q)
		var buf bytes.Buffer
		if err := renderJSON(&buf, r); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), r.Verdict.ExitCode, ""
	}
}

// tampered returns a remoteFunc that answers like hostSays and then lets the
// test alter the report, to stand in for a host that says something it
// should not.
func tampered(t *testing.T, in hostInputs, alter func(*Report)) remoteFunc {
	t.Helper()
	honest := hostSays(t, in, nil)
	return func(target, remoteBin string, args []string) ([]byte, int, string) {
		out, exit, _ := honest(target, remoteBin, args)
		var r Report
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatal(err)
		}
		alter(&r)
		var buf bytes.Buffer
		if err := renderJSON(&buf, r); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), exit, ""
	}
}

func dialSays(state, localAddr string, called *string) dialFunc {
	return func(addr string, _ time.Duration) Dial {
		if called != nil {
			*called = addr
		}
		return Dial{State: state, Target: addr, LocalAddr: localAddr, Summary: "dial " + state + "."}
	}
}

// fromClient is a dial that connects from the client's own Tailscale address.
func fromClient(state string) dialFunc { return dialSays(state, clientV4.String(), nil) }

var testCfg = checkConfig{Target: "myhost", RemoteBin: "reachcheck/reachcheck", Timeout: time.Second}

func wantVerdict(t *testing.T, r Report, result string) {
	t.Helper()
	if r.Verdict.Result != result {
		t.Fatalf("verdict = %s (exit %d), want %s\n%s\ndial: %s", r.Verdict.Result, r.Verdict.ExitCode, result, r.Verdict.Summary, r.Dial.Summary)
	}
}

func TestCheckReachable(t *testing.T) {
	var args []string
	var dialedAddr string
	r := buildCheckReport(testCfg, ask(22), hostSays(t, unprivileged(t), &args), dialSays(DialConnected, "100.64.0.2", &dialedAddr))

	wantVerdict(t, r, ResultReachable)
	if r.Verdict.ExitCode != 0 {
		t.Errorf("exit = %d", r.Verdict.ExitCode)
	}
	if dialedAddr != "100.64.0.1:22" {
		t.Errorf("dialed %q, want the host's Tailscale address", dialedAddr)
	}
	if got := strings.Join(args, " "); got != "host 22 --proto tcp --iface tailscale0 --json --from 100.64.0.2" {
		t.Errorf("remote arguments = %q", got)
	}
	if r.Mode != "check" || r.Target != "myhost" || r.From != "100.64.0.2" || r.Host.DialTarget != "100.64.0.1" {
		t.Errorf("report header wrong: %+v", r)
	}
	// ufw is still unknown, and the verdict says so instead of hiding it.
	wantState(t, layerNamed(t, r, LayerUfw), StateUnknown)
	if len(r.Verdict.UnknownLayers) != 1 || r.Verdict.UnknownLayers[0] != LayerUfw {
		t.Errorf("unknown layers = %v", r.Verdict.UnknownLayers)
	}
}

func TestCheckBlockedByFilter(t *testing.T) {
	r := buildCheckReport(testCfg, ask(9000), hostSays(t, unprivileged(t), nil), fromClient(DialTimeout))
	wantVerdict(t, r, ResultBlocked)
	if r.Verdict.BlockingLayer != LayerFilter || r.Verdict.ExitCode != 1 {
		t.Fatalf("blocked at %q, exit %d", r.Verdict.BlockingLayer, r.Verdict.ExitCode)
	}
	wantContains(t, r.Verdict.Fix, "Tailscale admin console")
	// In an ordinary block the layer keeps its fix.
	if layerNamed(t, r, LayerFilter).Fix == "" {
		t.Error("a blocked layer lost its fix outside a disagreement")
	}
}

// The disagreement cases, end to end: the layers and the real dial conflict,
// and the tool says so instead of picking a side.
func TestCheckDisagreement(t *testing.T) {
	root := asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt")

	// Every layer says open (ufw readable as root), and the dial fails.
	r := buildCheckReport(testCfg, ask(22), hostSays(t, root, nil), fromClient(DialTimeout))
	wantVerdict(t, r, ResultDisagreement)
	if r.Verdict.ExitCode != ExitDisagreement {
		t.Errorf("exit = %d", r.Verdict.ExitCode)
	}
	wantContains(t, r.Verdict.Summary, "does not pick a side")

	// The reverse: the filter says blocked, and the dial connects.
	r = buildCheckReport(testCfg, ask(9000), hostSays(t, root, nil), fromClient(DialConnected))
	wantVerdict(t, r, ResultDisagreement)
	wantContains(t, r.Verdict.Summary, "does not pick a side")

	// No fix is offered anywhere in a disagreement: not in the verdict, not
	// on the layer, not in the text, not in the JSON.
	if r.Verdict.BlockingLayer != "" || r.Verdict.Fix != "" {
		t.Errorf("a disagreement must not name a blocker or a fix: %+v", r.Verdict)
	}
	filter := layerNamed(t, r, LayerFilter)
	if filter.State != StateBlocked || filter.Fix != "" {
		t.Errorf("the contradicted layer still offers a fix: %q", filter.Fix)
	}
	if !strings.Contains(strings.Join(filter.Details, "\n"), "Fix withheld") {
		t.Errorf("the layer does not say its fix was withheld: %v", filter.Details)
	}
	var text, js bytes.Buffer
	if err := renderText(&text, r); err != nil {
		t.Fatal(err)
	}
	if err := renderJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"text": text.String(), "json": js.String()} {
		if strings.Contains(out, "login.tailscale.com") || strings.Contains(out, "Fix: ") {
			t.Errorf("the %s output of a disagreement still carries a fix:\n%s", name, out)
		}
	}
}

// With ufw unreadable and the dial failing, nothing explains the failure. The
// unknown layer is the suspect, but it is not convicted.
func TestCheckUndeterminedWhenUnknownAndDialFails(t *testing.T) {
	r := buildCheckReport(testCfg, ask(22), hostSays(t, unprivileged(t), nil), fromClient(DialTimeout))
	wantVerdict(t, r, ResultUndetermined)
	if r.Verdict.BlockingLayer != "" {
		t.Errorf("an unread layer was named as the blocker: %q", r.Verdict.BlockingLayer)
	}
}

// Everything the host can say wrong, or fail to say, must end as four unknown
// layers. None of it may be trusted into an answer.
func TestCheckRejectsWhatTheHostShouldNotSay(t *testing.T) {
	raw := func(body string, exit int) remoteFunc {
		return func(string, string, []string) ([]byte, int, string) { return []byte(body), exit, "" }
	}
	good := unprivileged(t)

	cases := map[string]remoteFunc{
		"ssh fails": func(string, string, []string) ([]byte, int, string) {
			return nil, 255, "running reachcheck on the host over ssh failed (exit 255): ssh: connect to host myhost port 22: Connection timed out"
		},
		"not a report":   raw("bash: reachcheck: command not found\n", 2),
		"other schema":   raw(`{"schema_version":999,"layers":[]}`, 2),
		"too few layers": tampered(t, good, func(r *Report) { r.Layers = r.Layers[:3] }),
		"layers out of order": tampered(t, good, func(r *Report) {
			r.Layers[0], r.Layers[1] = r.Layers[1], r.Layers[0]
		}),
		"unrecognised state":       tampered(t, good, func(r *Report) { r.Layers[2].State = "probably fine" }),
		"empty state":              tampered(t, good, func(r *Report) { r.Layers[2].State = "" }),
		"blocked without a fix":    tampered(t, good, func(r *Report) { r.Layers[0].State, r.Layers[0].Fix = StateBlocked, "" }),
		"unknown without a reason": tampered(t, good, func(r *Report) { r.Layers[2].Reason = "" }),
		"layer without a summary":  tampered(t, good, func(r *Report) { r.Layers[0].Summary = "" }),

		// A report that answers some other question.
		"another port":     tampered(t, good, func(r *Report) { r.Port = 443 }),
		"another protocol": tampered(t, good, func(r *Report) { r.Proto = "udp" }),
		"another peer":     tampered(t, good, func(r *Report) { r.From = "100.64.0.3" }),
		"no peer":          tampered(t, good, func(r *Report) { r.From = "" }),
		"not host mode":    tampered(t, good, func(r *Report) { r.Mode = "check" }),
		"claims a dial":    tampered(t, good, func(r *Report) { r.Dial.State = DialConnected }),

		// An address to dial that is not the host's own Tailscale address.
		"dial target is loopback": tampered(t, good, func(r *Report) {
			r.Host.DialTarget, r.Host.TailscaleIPs = "127.0.0.1", []string{"127.0.0.1"}
		}),
		"dial target is a LAN address": tampered(t, good, func(r *Report) {
			r.Host.DialTarget, r.Host.TailscaleIPs = "192.0.2.10", []string{"192.0.2.10"}
		}),
		"dial target not among the host's addresses": tampered(t, good, func(r *Report) { r.Host.DialTarget = "100.64.0.9" }),
		"dial target in the other family":            tampered(t, good, func(r *Report) { r.Host.DialTarget = hostV6.String() }),
		"dial target is not an address":              tampered(t, good, func(r *Report) { r.Host.DialTarget = "myhost" }),

		// The exit status and the report disagree.
		"exit status differs from the report": func(a, b string, args []string) ([]byte, int, string) {
			out, _, _ := hostSays(t, good, nil)(a, b, args)
			return out, 1, ""
		},
	}
	for name, remote := range cases {
		t.Run(name, func(t *testing.T) {
			var dialedAddr string
			r := buildCheckReport(testCfg, ask(22), remote, dialSays(DialConnected, clientV4.String(), &dialedAddr))
			if len(r.Layers) != 4 {
				t.Fatalf("report has %d layers, want 4", len(r.Layers))
			}
			for _, l := range r.Layers {
				wantState(t, l, StateUnknown)
			}
			// With nothing from the host there is no address to dial either.
			if dialedAddr != "" {
				t.Errorf("dialed %q on the word of a report that was rejected", dialedAddr)
			}
			wantVerdict(t, r, ResultUndetermined)
			if r.Verdict.ExitCode != ExitUndetermined || len(r.Verdict.UnknownLayers) != 4 {
				t.Errorf("exit %d, unknown %v", r.Verdict.ExitCode, r.Verdict.UnknownLayers)
			}
		})
	}
}

func TestInterpretRemote(t *testing.T) {
	report := []byte(`{"schema_version":1}`)

	// Host mode ends with 1, 2 or 3 after printing a report.
	for _, exit := range []int{ExitBlocked, ExitUndetermined, ExitDisagreement} {
		if out, got, problem := interpretRemote(report, "", exit); problem != "" || got != exit || out == nil {
			t.Errorf("exit %d: problem %q", exit, problem)
		}
	}
	// Anything else is not a report, even with JSON on stdout: ssh's own
	// failure (255), command not found (127), a usage error (64), and 0,
	// which host mode never returns.
	for _, exit := range []int{255, 127, 126, 64, 0, 130} {
		out, _, problem := interpretRemote(report, "Connection reset by peer", exit)
		if problem == "" {
			t.Errorf("exit %d with JSON on stdout was accepted as a report", exit)
		}
		// It comes back all the same, to show that the host did answer.
		if out == nil {
			t.Errorf("exit %d: a host that printed a report looks like one that could not be asked", exit)
		}
		if out, _, problem := interpretRemote([]byte("Welcome to myhost\n"), "", exit); problem == "" || out != nil {
			t.Errorf("exit %d: a login banner was taken for an answer", exit)
		}
	}
	if _, _, problem := interpretRemote(nil, "", ExitBlocked); problem == "" {
		t.Error("empty output was accepted as a report")
	}
	if _, _, problem := interpretRemote(nil, "bash: line 1: nope/reachcheck: No such file or directory", 127); !strings.Contains(problem, "No such file") {
		t.Errorf("the reason is lost: %q", problem)
	}
}

// --dial is for when the host could not be asked at all.
func TestCheckDialFallback(t *testing.T) {
	sshDown := func(string, string, []string) ([]byte, int, string) { return nil, 255, "ssh failed" }
	cfg := testCfg
	cfg.DialAddr = "100.64.0.1"

	// Host not asked, --dial given, and the connection leaves from the
	// client's Tailscale address: a real connection is still a real connection.
	var dialedAddr string
	r := buildCheckReport(cfg, ask(22), sshDown, dialSays(DialConnected, clientV4.String(), &dialedAddr))
	wantVerdict(t, r, ResultReachable)
	if dialedAddr != "100.64.0.1:22" || len(r.Verdict.UnknownLayers) != 4 {
		t.Errorf("dialed %q, unknown %v", dialedAddr, r.Verdict.UnknownLayers)
	}
	wantContains(t, r.Dial.Summary, "The host did not confirm it")

	r = buildCheckReport(cfg, ask(22), sshDown, fromClient(DialTimeout))
	wantVerdict(t, r, ResultUndetermined)

	// The host answered and named its address: --dial does not redirect the
	// connection away from the address the layers describe.
	cfg.DialAddr = "192.0.2.10"
	r = buildCheckReport(cfg, ask(22), hostSays(t, unprivileged(t), nil), dialSays(DialConnected, clientV4.String(), &dialedAddr))
	if dialedAddr != "100.64.0.1:22" {
		t.Errorf("dialed %q, want the host's reported Tailscale address", dialedAddr)
	}
	wantContains(t, r.Dial.Summary, "--dial 192.0.2.10 was ignored")

	// Naming the same address is not worth a remark.
	cfg.DialAddr = "100.64.0.1"
	r = buildCheckReport(cfg, ask(22), hostSays(t, unprivileged(t), nil), fromClient(DialConnected))
	if strings.Contains(r.Dial.Summary, "ignored") {
		t.Errorf("unexpected remark: %s", r.Dial.Summary)
	}

	// The host answered but could not say what its Tailscale address is. Its
	// layers describe no address, so no address is dialed on their behalf,
	// and a listener block cannot be turned into a disagreement by --dial.
	noTailscale := unprivileged(t)
	down := apiResult{Err: errExit1}
	noTailscale.TS = tsInput{Status: down, Prefs: down, Matches: down}
	never := func(string, time.Duration) Dial {
		t.Fatal("no connection should have been attempted")
		return Dial{}
	}
	r = buildCheckReport(cfg, ask(631), hostSays(t, noTailscale, nil), never)
	if r.Dial.State != DialNotRun {
		t.Errorf("dial state = %q", r.Dial.State)
	}
	wantVerdict(t, r, ResultBlocked) // the loopback-only listener, unconfirmed
}

func TestCheckDialNotAttempted(t *testing.T) {
	never := func(string, time.Duration) Dial {
		t.Fatal("no connection should have been attempted")
		return Dial{}
	}

	// UDP: an attempt proves nothing, so none is made and none is claimed.
	q := ask(53)
	q.Proto = "udp"
	in := unprivileged(t)
	in.SS = cmdResult{Out: fixture(t, "ss_udp.txt")}
	r := buildCheckReport(testCfg, q, hostSays(t, in, nil), never)
	if r.Dial.State != DialNotRun {
		t.Errorf("dial state = %q, want not_run", r.Dial.State)
	}
	if r.Verdict.Result == ResultReachable {
		t.Error("UDP reported reachable without a connection")
	}

	// The host could not be asked, and no address was given.
	sshDown := func(string, string, []string) ([]byte, int, string) { return nil, 255, "ssh failed" }
	r = buildCheckReport(testCfg, ask(22), sshDown, never)
	wantVerdict(t, r, ResultUndetermined)
	if r.Dial.State != DialNotRun {
		t.Errorf("dial = %q", r.Dial.State)
	}
	wantContains(t, r.Dial.Summary, "--dial")
}

// A connection that left this machine from some other address than the peer
// the layers were evaluated for went by a different path (a LAN route, say).
// It must not turn into "reachable", and it must not contradict the layers.
func TestCheckDoesNotCountAConnectionFromAnotherAddress(t *testing.T) {
	viaLAN := dialSays(DialConnected, "192.0.2.50", nil)

	r := buildCheckReport(testCfg, ask(22), hostSays(t, unprivileged(t), nil), viaLAN)
	if r.Dial.State != DialMismatch {
		t.Fatalf("dial state = %q, want mismatch", r.Dial.State)
	}
	wantContains(t, r.Dial.Summary, "different path")
	wantVerdict(t, r, ResultUndetermined) // ufw unknown, and no counted connection
	if r.Verdict.ExitCode == 0 {
		t.Error("exit 0 for a connection that did not test the path")
	}

	// A filter block is not contradicted by it either.
	r = buildCheckReport(testCfg, ask(9000), hostSays(t, unprivileged(t), nil), viaLAN)
	wantVerdict(t, r, ResultBlocked)

	// Nor is a fully open set of layers confirmed by it.
	root := asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt")
	r = buildCheckReport(testCfg, ask(22), hostSays(t, root, nil), viaLAN)
	wantVerdict(t, r, ResultOpenUnconfirmed)

	// A source address that could not be read is not assumed to match.
	r = buildCheckReport(testCfg, ask(22), hostSays(t, root, nil), dialSays(DialConnected, "", nil))
	if r.Dial.State != DialMismatch {
		t.Errorf("dial state = %q, want mismatch", r.Dial.State)
	}
}

func TestCheckReportShape(t *testing.T) {
	r := buildCheckReport(testCfg, ask(9000), hostSays(t, unprivileged(t), nil), fromClient(DialTimeout))
	var buf bytes.Buffer
	if err := renderJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	assertShape(t, buf.Bytes())

	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Verdict.Result != r.Verdict.Result || len(back.Layers) != 4 {
		t.Error("the report does not survive a JSON round trip")
	}

	// The failure path has the same shape.
	sshDown := func(string, string, []string) ([]byte, int, string) { return nil, 255, "ssh failed" }
	buf.Reset()
	if err := renderJSON(&buf, buildCheckReport(testCfg, ask(22), sshDown, fromClient(DialTimeout))); err != nil {
		t.Fatal(err)
	}
	assertShape(t, buf.Bytes())
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"reachcheck/reachcheck": `'reachcheck/reachcheck'`,
		"my dir/reachcheck":     `'my dir/reachcheck'`,
		"x'; rm -rf ~; '":       `'x'\''; rm -rf ~; '\'''`,
		"$(id)":                 `'$(id)'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
