package main

import "testing"

func layers(listener, docker, ufw, filter State) []Layer {
	mk := func(name string, s State) Layer {
		return Layer{Name: name, State: s, Summary: name + " is " + string(s), Fix: "fix " + name, Details: []string{}}
	}
	return []Layer{mk(LayerListener, listener), mk(LayerDocker, docker), mk(LayerUfw, ufw), mk(LayerFilter, filter)}
}

func dialed(state string) Dial {
	return Dial{State: state, Target: "100.64.0.1:8096", Summary: "dial " + state}
}

func TestVerdict(t *testing.T) {
	const (
		o = StateOpen
		b = StateBlocked
		u = StateUnknown
		n = StateNotApplicable
	)
	cases := []struct {
		name    string
		layers  []Layer
		dial    string
		want    string
		exit    int
		blocker string
	}{
		{"all open, connected", layers(o, n, o, o), DialConnected, ResultReachable, 0, ""},
		{"ufw unknown, connected", layers(o, n, u, o), DialConnected, ResultReachable, 0, ""},

		{"filter blocks, timeout", layers(o, n, o, b), DialTimeout, ResultBlocked, 1, LayerFilter},
		{"listener blocks, refused", layers(b, n, o, o), DialRefused, ResultBlocked, 1, LayerListener},
		{"two blockers: the first is named", layers(b, n, o, b), DialTimeout, ResultBlocked, 1, LayerListener},
		{"blocked, no dial", layers(o, n, b, o), DialNotRun, ResultBlocked, 1, LayerUfw},
		{"blocked, dial inconclusive", layers(o, b, n, o), DialError, ResultBlocked, 1, LayerDocker},
		{"blocked and another layer unknown", layers(o, n, u, b), DialTimeout, ResultBlocked, 1, LayerFilter},

		{"ufw unknown, no dial", layers(o, n, u, o), DialNotRun, ResultUndetermined, 2, ""},
		{"ufw unknown, dial failed", layers(o, n, u, o), DialTimeout, ResultUndetermined, 2, ""},
		{"ufw unknown, dial inconclusive", layers(o, n, u, o), DialError, ResultUndetermined, 2, ""},
		{"everything unknown, no dial", layers(u, u, u, u), DialNotRun, ResultUndetermined, 2, ""},
		{"everything unknown, dial refused", layers(u, u, u, u), DialRefused, ResultUndetermined, 2, ""},

		{"all open, no dial", layers(o, n, o, o), DialNotRun, ResultOpenUnconfirmed, 2, ""},
		{"all open, dial inconclusive", layers(o, o, n, o), DialError, ResultOpenUnconfirmed, 2, ""},

		// The disagreement cases: the layers and the real dial conflict.
		{"layers open, dial times out", layers(o, n, o, o), DialTimeout, ResultDisagreement, 3, ""},
		{"layers open, dial refused", layers(o, o, n, o), DialRefused, ResultDisagreement, 3, ""},
		{"layer blocks, dial connects", layers(o, n, o, b), DialConnected, ResultDisagreement, 3, ""},
		{"layer blocks, another unknown, dial connects", layers(o, n, u, b), DialConnected, ResultDisagreement, 3, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := decide(c.layers, dialed(c.dial))
			if v.Result != c.want || v.ExitCode != c.exit {
				t.Fatalf("verdict = %s (exit %d), want %s (exit %d)\n%s", v.Result, v.ExitCode, c.want, c.exit, v.Summary)
			}
			if v.BlockingLayer != c.blocker {
				t.Errorf("blocking layer = %q, want %q", v.BlockingLayer, c.blocker)
			}
			if v.Result == ResultBlocked && v.Fix != "fix "+c.blocker {
				t.Errorf("fix = %q, want the first blocker's fix", v.Fix)
			}
			if v.Result != ResultBlocked && v.Fix != "" {
				t.Errorf("a %s verdict must not carry a fix: %q", v.Result, v.Fix)
			}
			if v.Summary == "" || v.UnknownLayers == nil || v.Notes == nil {
				t.Errorf("verdict shape incomplete: %+v", v)
			}
		})
	}
}

// The rule the whole tool rests on, checked over every combination of four
// layer states and every dial outcome (4^4 x 5 = 1280 cases):
//
//   - "reachable" and exit 0 require a real successful connection.
//   - An unknown layer never yields "reachable" or "open" on its own.
//   - A blocked layer is never reported as reachable or open.
func TestUnknownIsNeverCountedAsOpen(t *testing.T) {
	states := []State{StateOpen, StateBlocked, StateUnknown, StateNotApplicable}
	dials := []string{DialConnected, DialRefused, DialTimeout, DialError, DialMismatch, DialNotRun}

	for _, a := range states {
		for _, b := range states {
			for _, c := range states {
				for _, d := range states {
					for _, dial := range dials {
						ls := layers(a, b, c, d)
						v := decide(ls, dialed(dial))
						connected := dial == DialConnected
						anyUnknown, anyBlocked := false, false
						for _, l := range ls {
							anyUnknown = anyUnknown || l.State == StateUnknown
							anyBlocked = anyBlocked || l.State == StateBlocked
						}
						fail := func(msg string) {
							t.Errorf("%v %v %v %v dial=%s -> %s (exit %d): %s", a, b, c, d, dial, v.Result, v.ExitCode, msg)
						}

						if (v.ExitCode == 0) != (v.Result == ResultReachable) {
							fail("exit 0 and \"reachable\" must coincide")
						}
						if v.Result == ResultReachable && !connected {
							fail("reachable without a successful connection")
						}
						if anyUnknown && !connected && (v.Result == ResultReachable || v.Result == ResultOpenUnconfirmed) {
							fail("an unknown layer was counted as open")
						}
						if anyBlocked && (v.Result == ResultReachable || v.Result == ResultOpenUnconfirmed) {
							fail("a blocked layer was reported as open")
						}
						if anyUnknown && len(v.UnknownLayers) == 0 {
							fail("unknown layers were not listed")
						}
						if v.Result == ResultBlocked && !anyBlocked {
							fail("blocked verdict with no blocking layer")
						}
					}
				}
			}
		}
	}
}

func TestVerdictFailsClosedOnBadInput(t *testing.T) {
	// A state this program does not recognise is treated as unknown.
	odd := layers(StateOpen, StateNotApplicable, State("fine"), StateOpen)
	if v := decide(odd, dialed(DialNotRun)); v.Result != ResultUndetermined {
		t.Errorf("unrecognised state: verdict = %s, want undetermined", v.Result)
	}
	odd = layers(StateOpen, StateNotApplicable, State(""), StateOpen)
	if v := decide(odd, dialed(DialNotRun)); v.Result != ResultUndetermined {
		t.Errorf("empty state: verdict = %s, want undetermined", v.Result)
	}

	// A layer that is missing altogether was not inspected: unknown.
	missing := layers(StateOpen, StateNotApplicable, StateOpen, StateOpen)[:3]
	v := decide(missing, dialed(DialNotRun))
	if v.Result != ResultUndetermined || len(v.UnknownLayers) != 1 || v.UnknownLayers[0] != LayerFilter {
		t.Errorf("missing layer: verdict = %s, unknown = %v", v.Result, v.UnknownLayers)
	}
	if v := decide(nil, dialed(DialNotRun)); v.Result != ResultUndetermined || len(v.UnknownLayers) != 4 {
		t.Errorf("no layers: verdict = %s, unknown = %v", v.Result, v.UnknownLayers)
	}

	// An unrecognised dial state is not a successful connection.
	if v := decide(layers(StateOpen, StateOpen, StateOpen, StateOpen), dialed("ok")); v.Result == ResultReachable {
		t.Error("an unrecognised dial state was treated as connected")
	}
}
