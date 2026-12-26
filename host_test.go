package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden JSON files")

// Whole-host cases: all four layers evaluated together from fixtures.
func TestHostReport(t *testing.T) {
	cases := []struct {
		name    string
		in      hostInputs
		port    int
		states  [4]State // listener, docker, ufw, filter
		verdict string
		blocker string
	}{
		{"unprivileged: ufw unknown keeps an otherwise open port undetermined",
			unprivileged(t), 22,
			[4]State{StateOpen, StateNotApplicable, StateUnknown, StateOpen}, ResultUndetermined, ""},
		{"unprivileged: ACL block is still a definite answer",
			unprivileged(t), 9000,
			[4]State{StateOpen, StateNotApplicable, StateUnknown, StateBlocked}, ResultBlocked, LayerFilter},
		{"unprivileged: nothing listening",
			unprivileged(t), 5000,
			[4]State{StateBlocked, StateNotApplicable, StateUnknown, StateBlocked}, ResultBlocked, LayerListener},
		{"unprivileged: loopback-only listener",
			unprivileged(t), 631,
			[4]State{StateBlocked, StateNotApplicable, StateUnknown, StateOpen}, ResultBlocked, LayerListener},
		{"Docker-published: ufw is out of the path, so nothing is unknown",
			unprivileged(t), 7000,
			[4]State{StateOpen, StateOpen, StateNotApplicable, StateOpen}, ResultOpenUnconfirmed, ""},
		{"Docker-published on loopback only",
			unprivileged(t), 7001,
			[4]State{StateBlocked, StateBlocked, StateNotApplicable, StateBlocked}, ResultBlocked, LayerListener},
		{"Docker-published without a host socket",
			unprivileged(t), 8500,
			[4]State{StateNotApplicable, StateOpen, StateNotApplicable, StateOpen}, ResultOpenUnconfirmed, ""},
		{"root: ufw allows",
			asRoot(t, "ufw_active.txt", "iptables_input_ufw_first.txt"), 8096,
			[4]State{StateOpen, StateNotApplicable, StateOpen, StateOpen}, ResultOpenUnconfirmed, ""},
		{"root: ufw denies and sees the traffic",
			asRoot(t, "ufw_active.txt", "iptables_input_no_ts.txt"), 3001,
			[4]State{StateOpen, StateNotApplicable, StateBlocked, StateOpen}, ResultBlocked, LayerUfw},
		{"root: ufw would deny, chain order not worked out",
			asRoot(t, "ufw_active.txt", "iptables_input_ufw_first.txt"), 3001,
			[4]State{StateOpen, StateNotApplicable, StateUnknown, StateOpen}, ResultUndetermined, ""},
		{"root: ufw would deny, but Tailscale accepts first",
			asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt"), 3001,
			[4]State{StateOpen, StateNotApplicable, StateNotApplicable, StateOpen}, ResultOpenUnconfirmed, ""},
		{"root: ufw inactive",
			asRoot(t, "ufw_inactive.txt", "iptables_input_no_ts.txt"), 3001,
			[4]State{StateOpen, StateNotApplicable, StateNotApplicable, StateOpen}, ResultOpenUnconfirmed, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := buildHostReport(c.in, ask(c.port))
			if len(r.Layers) != 4 {
				t.Fatalf("%d layers, want 4", len(r.Layers))
			}
			for i, name := range layerOrder {
				if r.Layers[i].Name != name {
					t.Fatalf("layer %d is %q, want %q", i, r.Layers[i].Name, name)
				}
				wantState(t, r.Layers[i], c.states[i])
			}
			if r.Verdict.Result != c.verdict || r.Verdict.BlockingLayer != c.blocker {
				t.Errorf("verdict = %s at %q, want %s at %q\n%s", r.Verdict.Result, r.Verdict.BlockingLayer, c.verdict, c.blocker, r.Verdict.Summary)
			}
			// Host mode never connects, and never claims to have.
			if r.Dial.State != DialNotRun {
				t.Errorf("dial state = %q, want not_run", r.Dial.State)
			}
			if r.Verdict.ExitCode == 0 {
				t.Error("host mode made no connection and must not exit 0")
			}
		})
	}
}

// An unknown layer never yields a "reachable" (or "open") verdict on its own,
// whichever layer it is.
func TestHostUnknownLayerNeverYieldsOpen(t *testing.T) {
	down := apiResult{Err: errExit1}
	breakIt := map[string]func(*hostInputs){
		"listener unreadable": func(in *hostInputs) { in.SS = cmdResult{Err: errExit1} },
		"docker unreadable":   func(in *hostInputs) { in.Docker = dockerInput{Err: errExit1} },
		"ufw unreadable": func(in *hostInputs) {
			in.Ufw = ufwInput{Status: cmdResult{Out: "ERROR: You need to be root", Err: errExit1}}
		},
		"filter unreadable": func(in *hostInputs) { in.TS.Matches = apiResult{Code: 403, Body: []byte("denied")} },
		"tailscale down":    func(in *hostInputs) { in.TS = tsInput{Status: down, Prefs: down, Matches: down} },
	}
	for name, breakFn := range breakIt {
		t.Run(name, func(t *testing.T) {
			// Start from a host where every layer is readable and open.
			in := asRoot(t, "ufw_active.txt", "iptables_input_ufw_first.txt")
			if base := buildHostReport(in, ask(8096)); base.Verdict.Result != ResultOpenUnconfirmed {
				t.Fatalf("baseline is %s, want open_unconfirmed", base.Verdict.Result)
			}
			breakFn(&in)
			r := buildHostReport(in, ask(8096))
			if r.Verdict.Result != ResultUndetermined || r.Verdict.ExitCode != ExitUndetermined {
				t.Errorf("verdict = %s (exit %d), want undetermined\n%s", r.Verdict.Result, r.Verdict.ExitCode, r.Verdict.Summary)
			}
			if len(r.Verdict.UnknownLayers) == 0 {
				t.Error("no unknown layer listed")
			}
		})
	}
}

func TestHostReportHeader(t *testing.T) {
	r := buildHostReport(unprivileged(t), ask(22))
	if r.SchemaVersion != SchemaVersion || r.Mode != "host" || r.Port != 22 || r.Proto != "tcp" || r.From != "100.64.0.2" {
		t.Errorf("header wrong: %+v", r)
	}
	if strings.Join(r.Host.TailscaleIPs, ",") != "100.64.0.1,fd7a:115c:a1e0::1" || r.Host.DialTarget != "100.64.0.1" || r.Host.Root {
		t.Errorf("host info wrong: %+v", r.Host)
	}

	// An IPv6 peer is answered for the host's IPv6 address.
	q := ask(22)
	q.From = clientV6
	if r := buildHostReport(unprivileged(t), q); r.Host.DialTarget != hostV6.String() {
		t.Errorf("dial target for an IPv6 peer = %q", r.Host.DialTarget)
	}
}

// The JSON shape is a contract. These golden files pin it byte for byte.
func TestGoldenJSON(t *testing.T) {
	cases := map[string]Report{
		"golden_host_unprivileged.json":  buildHostReport(unprivileged(t), ask(22)),
		"golden_host_acl_blocked.json":   buildHostReport(unprivileged(t), ask(9000)),
		"golden_host_root_bypassed.json": buildHostReport(asRoot(t, "ufw_active.txt", "iptables_input_ts_first.txt"), ask(9000)),
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			if r.Host.Version != version {
				t.Errorf("the report says version %q, want %q", r.Host.Version, version)
			}
			r.Host.Version = "1.2.3" // so that a release leaves these files alone
			var buf bytes.Buffer
			if err := renderJSON(&buf, r); err != nil {
				t.Fatal(err)
			}
			assertShape(t, buf.Bytes())
			path := filepath.Join("testdata", name)
			if *update {
				if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run `go test -run Golden -update` to create it)", err)
			}
			// Compare as text with line endings normalised, so a checkout that
			// converted them does not fail the test.
			if got, want := buf.String(), strings.ReplaceAll(string(want), "\r\n", "\n"); got != want {
				t.Errorf("JSON differs from %s.\ngot:\n%s\nwant:\n%s", path, got, want)
			}
		})
	}
}

// assertShape checks the documented keys: every one present, none extra, and
// lists never null. This is the shape the README documents.
func assertShape(t *testing.T, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte("null")) {
		t.Errorf("the report contains a JSON null; every field must have a value:\n%s", data)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	wantKeys(t, "report", top, "schema_version", "mode", "target", "port", "proto", "from", "host", "layers", "dial", "verdict")

	var host, dial, verdict map[string]json.RawMessage
	var ls []map[string]json.RawMessage
	for raw, into := range map[string]any{"host": &host, "dial": &dial, "verdict": &verdict, "layers": &ls} {
		if err := json.Unmarshal(top[raw], into); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	wantKeys(t, "host", host, "tailscale_ips", "dial_target", "root", "version")
	wantKeys(t, "dial", dial, "state", "target", "local_addr", "elapsed_ms", "summary")
	wantKeys(t, "verdict", verdict, "result", "exit_code", "blocking_layer", "summary", "fix", "unknown_layers", "notes")
	if len(ls) != 4 {
		t.Fatalf("%d layers, want 4", len(ls))
	}
	for _, l := range ls {
		wantKeys(t, "layer", l, "name", "state", "summary", "details", "fix", "unknown_reason", "how_to_resolve")
	}
}

func wantKeys(t *testing.T, what string, got map[string]json.RawMessage, want ...string) {
	t.Helper()
	var have []string
	for k := range got {
		have = append(have, k)
	}
	sort.Strings(have)
	sort.Strings(want)
	if strings.Join(have, ",") != strings.Join(want, ",") {
		t.Errorf("%s keys = %v, want %v", what, have, want)
	}
}

func TestRenderText(t *testing.T) {
	var buf bytes.Buffer
	if err := renderText(&buf, buildHostReport(unprivileged(t), ask(9000))); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"TCP port 9000 on this host (100.64.0.1), asked for peer 100.64.0.2",
		"1. Listener", "2. Docker publishing", "3. ufw", "4. Tailscale filter", "5. Real connection",
		"UNKNOWN", "Why unknown:", "To find out:", "BLOCKED", "Fix:", "NOT RUN",
		"VERDICT: BLOCKED", "(exit code 1)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
}
