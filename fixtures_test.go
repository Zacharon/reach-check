package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Shared test helpers. Every fixture is synthetic; see testdata/README.md.

var (
	hostV4   = netip.MustParseAddr("100.64.0.1")
	hostV6   = netip.MustParseAddr("fd7a:115c:a1e0::1")
	clientV4 = netip.MustParseAddr("100.64.0.2")
	clientV6 = netip.MustParseAddr("fd7a:115c:a1e0::2")
	otherV4  = netip.MustParseAddr("100.64.0.3")
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ask builds the question "TCP port, from the client".
func ask(port int) query {
	return query{Port: port, Proto: "tcp", From: clientV4, Iface: "tailscale0", SudoCmd: "sudo reachcheck host " + itoa(port)}
}

func ok(body string) apiResult { return apiResult{Body: []byte(body), Code: 200} }

func tsGood(t *testing.T) tsInput {
	t.Helper()
	return tsInput{
		Status:  ok(fixture(t, "ts_status.json")),
		Prefs:   ok(fixture(t, "ts_prefs.json")),
		Matches: ok(fixture(t, "ts_matches.json")),
	}
}

var errExit1 = errors.New("exit status 1")

// unprivileged is the host as an ordinary user sees it: everything readable
// except ufw.
func unprivileged(t *testing.T) hostInputs {
	t.Helper()
	return hostInputs{
		SS:     cmdResult{Out: fixture(t, "ss_tcp.txt")},
		Docker: dockerInput{Body: []byte(fixture(t, "docker_containers.json"))},
		TS:     tsGood(t),
		Ufw:    ufwInput{Status: cmdResult{Out: fixture(t, "ufw_not_root.txt"), Err: errExit1}},
	}
}

// asRoot is the same host inspected as root, with the given ufw status and
// INPUT chain fixtures.
func asRoot(t *testing.T, ufwStatus, iptInput string) hostInputs {
	t.Helper()
	in := unprivileged(t)
	in.Root = true
	in.Ufw = ufwInput{
		Status:   cmdResult{Out: fixture(t, ufwStatus)},
		IptInput: cmdResult{Out: fixture(t, iptInput)},
		IptTS:    cmdResult{Out: fixture(t, "iptables_ts_input.txt")},
	}
	return in
}

func layerNamed(t *testing.T, r Report, name string) Layer {
	t.Helper()
	for _, l := range r.Layers {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("report has no layer %q", name)
	return Layer{}
}

func wantState(t *testing.T, l Layer, want State) {
	t.Helper()
	if l.State != want {
		t.Fatalf("%s: state = %q, want %q\nsummary: %s\nreason: %s", l.Name, l.State, want, l.Summary, l.Reason)
	}
	// The shape rules every layer result must keep.
	switch l.State {
	case StateBlocked:
		if l.Fix == "" {
			t.Errorf("%s is blocked but names no fix", l.Name)
		}
	case StateUnknown:
		if l.Reason == "" || l.Resolve == "" {
			t.Errorf("%s is unknown but gives no reason (%q) or no way to resolve it (%q)", l.Name, l.Reason, l.Resolve)
		}
	}
	if l.Details == nil {
		t.Errorf("%s: details is nil; it must always be a list", l.Name)
	}
	if l.Summary == "" {
		t.Errorf("%s: empty summary", l.Name)
	}
}

func wantContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("got %q, want it to contain %q", got, want)
	}
}
