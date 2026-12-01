package main

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// Regression tests for the findings of the independent review (EVIDENCE.md,
// section 4).

// A host socket and a Docker publication are alternative ways to serve a
// port. Treating them as two gates in a row named the wrong layer.
func TestReviewDockerAndSocketAreAlternativePaths(t *testing.T) {
	// Docker serves the Tailscale address by NAT (no socket of its own), and
	// an unrelated service listens on loopback under the same port number.
	// The loopback socket is not what stands between the client and the port.
	ss := "LISTEN 0 4096 127.0.0.1:8500 0.0.0.0:*\n"
	in := dockerInput{Body: []byte(fixture(t, "docker_containers.json"))}
	q := ask(8500)
	docker := evalDocker(in, q, hostV4, socketCovers(ss, nil, q, hostV4))
	wantState(t, docker, StateOpen)
	wantState(t, evalListener(ss, nil, q, hostV4, docker, nil), StateNotApplicable)

	// Docker could not be read and no host socket covers the address. Docker
	// may be forwarding the port, so "start the service" would be a guess.
	unreadable := evalDocker(dockerInput{Err: errors.New("permission denied")}, q, hostV4, false)
	wantState(t, unreadable, StateUnknown)
	wantState(t, evalListener("", nil, q, hostV4, unreadable, nil), StateUnknown)
	wantState(t, evalListener(ss, nil, q, hostV4, unreadable, nil), StateUnknown)

	// The reverse: a container publishes the port on loopback only, and a
	// separate host service listens on the Tailscale address. Docker is not
	// in that port's path, and ufw does apply to the host service.
	ss = "LISTEN 0 4096 127.0.0.1:7001 0.0.0.0:*\nLISTEN 0 4096 100.64.0.1:7001 0.0.0.0:*\n"
	q = ask(7001)
	covered := socketCovers(ss, nil, q, hostV4)
	if !covered {
		t.Fatal("the socket on the Tailscale address was not recognised")
	}
	docker = evalDocker(in, q, hostV4, covered)
	wantState(t, docker, StateNotApplicable)
	wantContains(t, docker.Summary, "not in this port's path")
	wantState(t, evalListener(ss, nil, q, hostV4, docker, nil), StateOpen)

	host := unprivileged(t)
	host.SS = cmdResult{Out: ss}
	r := buildHostReport(host, q)
	wantState(t, layerNamed(t, r, LayerUfw), StateUnknown) // not "bypassed by Docker"
}

func TestReviewDockerRespectsAddressFamily(t *testing.T) {
	v4only := dockerInput{Body: []byte(`[{"Names":["/v4"],"State":"running","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8081,"Type":"tcp"}]}]`)}
	q := ask(8081)
	q.From = clientV6
	l := evalDocker(v4only, q, hostV6, false)
	wantState(t, l, StateBlocked) // an IPv4 wildcard does not serve an IPv6 address
	wantContains(t, l.Fix, `"[fd7a:115c:a1e0::1]:8081:80"`)

	// "::" for an IPv4 question may or may not take IPv4. Not decided here.
	v6only := dockerInput{Body: []byte(`[{"Names":["/v6"],"State":"running","Ports":[{"IP":"::","PrivatePort":80,"PublicPort":8081,"Type":"tcp"}]}]`)}
	wantState(t, evalDocker(v6only, ask(8081), hostV4, false), StateUnknown)
	wantState(t, evalDocker(v6only, q, hostV6, false), StateOpen)

	// With the Tailscale address unknown, the family still has to match.
	wantState(t, evalDocker(v4only, q, netip.Addr{}, false), StateBlocked)
}

func TestReviewComposeMappingMatchesTheQuestion(t *testing.T) {
	udp := ask(5300)
	udp.Proto = "udp"
	in := dockerInput{Body: []byte(`[{"Names":["/dns"],"State":"running","Ports":[{"IP":"127.0.0.1","PrivatePort":53,"PublicPort":5300,"Type":"udp"}]}]`)}
	l := evalDocker(in, udp, hostV4, false)
	wantState(t, l, StateBlocked)
	for _, want := range []string{`"127.0.0.1:5300:53/udp"`, `"100.64.0.1:5300:53/udp"`, `"5300:53/udp"`} {
		wantContains(t, l.Fix, want)
	}
}

func TestReviewDockerRejectsIncompleteAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"null":                      `null`,
		"empty body":                ``,
		"a container with no state": `[{"Names":["/x"],"Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":7000,"Type":"tcp"}]}]`,
		"an empty object":           `[{}]`,
	} {
		t.Run(name, func(t *testing.T) {
			wantState(t, evalDocker(dockerInput{Body: []byte(body)}, ask(7000), hostV4, false), StateUnknown)
		})
	}
	// An empty list is a real answer: no containers.
	wantState(t, evalDocker(dockerInput{Body: []byte(`[]`)}, ask(7000), hostV4, false), StateNotApplicable)
}

func TestReviewListenerReadsEveryColumn(t *testing.T) {
	none := Layer{Name: LayerDocker, State: StateNotApplicable}
	for name, line := range map[string]string{
		"not a socket state":   "BANANA 0 4096 0.0.0.0:22 0.0.0.0:*",
		"queue is not numeric": "LISTEN x 4096 0.0.0.0:22 0.0.0.0:*",
		"peer is not a peer":   "LISTEN 0 4096 0.0.0.0:22 something",
		"too few columns":      "LISTEN 0 4096 0.0.0.0:22",
		"empty interface":      "LISTEN 0 4096 0.0.0.0%:22 0.0.0.0:*",
	} {
		t.Run(name, func(t *testing.T) {
			wantState(t, evalListener(line+"\n", nil, ask(22), hostV4, none, nil), StateUnknown)
		})
	}
}

func TestReviewListenerHonoursInterfaceAndFamily(t *testing.T) {
	none := Layer{Name: LayerDocker, State: StateNotApplicable}

	// A wildcard socket bound to another interface does not take traffic
	// that arrives on the Tailscale interface.
	l := evalListener("LISTEN 0 4096 0.0.0.0%eth0:8096 0.0.0.0:*\n", nil, ask(8096), hostV4, none, nil)
	wantState(t, l, StateBlocked)
	// Bound to the Tailscale interface, it does.
	l = evalListener("LISTEN 0 4096 0.0.0.0%tailscale0:8096 0.0.0.0:*\n", nil, ask(8096), hostV4, none, nil)
	wantState(t, l, StateOpen)

	// Tailscale's address unknown, IPv6 question: an IPv4 wildcard is not
	// enough to say "open".
	q := ask(8096)
	q.From = clientV6
	l = evalListener("LISTEN 0 4096 0.0.0.0:8096 0.0.0.0:*\n", nil, q, netip.Addr{}, none, nil)
	if l.State == StateOpen {
		t.Errorf("an IPv4 wildcard was reported open for an IPv6 question: %s", l.Summary)
	}
	l = evalListener("LISTEN 0 4096 [::]:8096 [::]:*\n", nil, q, netip.Addr{}, none, nil)
	wantState(t, l, StateOpen)

	// The advice for an IPv6 question names the IPv6 wildcard.
	l = evalListener("LISTEN 0 4096 [::1]:8096 [::]:*\n", nil, q, hostV6, none, nil)
	wantState(t, l, StateBlocked)
	wantContains(t, l.Fix, "[::]")
	if strings.Contains(l.Fix, "0.0.0.0") {
		t.Errorf("IPv6 advice offers the IPv4 wildcard: %s", l.Fix)
	}
}

func TestReviewFilterRejectsIncompleteAnswers(t *testing.T) {
	cases := map[string]func(*tsInput){
		"filter is null":          func(in *tsInput) { in.Matches = ok(`null`) },
		"filter entry is empty":   func(in *tsInput) { in.Matches = ok(`[{}]`) },
		"filter entry lacks Dsts": func(in *tsInput) { in.Matches = ok(`[{"IPProto":[6],"Srcs":["100.64.0.2/32"]}]`) },
		"filter entry lacks Srcs": func(in *tsInput) { in.Matches = ok(`[{"IPProto":[6],"Dsts":[]}]`) },
		"destination lacks a bound": func(in *tsInput) {
			in.Matches = ok(`[{"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"Last":65535}}]}]`)
		},
		"destination lacks ports": func(in *tsInput) { in.Matches = ok(`[{"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32"}]}]`) },
		"port range is backwards": func(in *tsInput) {
			in.Matches = ok(`[{"Srcs":["100.64.0.2/32"],"Dsts":[{"Net":"100.64.0.1/32","Ports":{"First":30,"Last":20}}]}]`)
		},
		"prefs lack ShieldsUp":      func(in *tsInput) { in.Prefs = ok(`{"NetfilterMode":2}`) },
		"prefs are an empty object": func(in *tsInput) { in.Prefs = ok(`{}`) },
		"backend state is new to us": func(in *tsInput) {
			in.Status = ok(`{"BackendState":"Hibernating","Self":{"TailscaleIPs":["100.64.0.1"]}}`)
		},
		"backend state is missing": func(in *tsInput) { in.Status = ok(`{"Self":{"TailscaleIPs":["100.64.0.1"]}}`) },
	}
	for name, breakFn := range cases {
		t.Run(name, func(t *testing.T) {
			in := tsGood(t)
			breakFn(&in)
			wantState(t, evalFilter(in, ask(22), hostV4), StateUnknown)
		})
	}

	// An empty list is a real answer: this node accepts nothing.
	in := tsGood(t)
	in.Matches = ok(`[]`)
	wantState(t, evalFilter(in, ask(22), hostV4), StateBlocked)

	// A grant-only entry (no destinations) is well formed and opens no port.
	in.Matches = ok(`[{"IPProto":[6],"Srcs":["100.64.0.2/32"],"SrcCaps":null,"Dsts":null,"Caps":[{"Dst":"100.64.0.1/32","Cap":"example.com/cap/x"}]}]`)
	wantState(t, evalFilter(in, ask(22), hostV4), StateBlocked)

	// Known not-connected states are a block with a fix.
	for _, state := range []string{"Stopped", "NeedsLogin", "NeedsMachineAuth", "NoState", "Starting"} {
		in := tsGood(t)
		in.Status = ok(`{"BackendState":"` + state + `","Self":{"TailscaleIPs":["100.64.0.1"]}}`)
		wantState(t, evalFilter(in, ask(22), hostV4), StateBlocked)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// A report that could not be written is not an answer in either output mode.
func TestReviewWriteFailureIsNotAnAnswer(t *testing.T) {
	r := buildHostReport(unprivileged(t), ask(9000)) // blocked, exit 1
	for _, asJSON := range []bool{false, true} {
		var stderr bytes.Buffer
		if code := emit(r, asJSON, failingWriter{}, &stderr); code != ExitUndetermined {
			t.Errorf("json=%v: exit %d after a failed write, want %d", asJSON, code, ExitUndetermined)
		}
		if stderr.Len() == 0 {
			t.Errorf("json=%v: the failed write was not reported", asJSON)
		}
		var stdout bytes.Buffer
		if code := emit(r, asJSON, &stdout, &stderr); code != ExitBlocked {
			t.Errorf("json=%v: exit %d, want the verdict's %d", asJSON, code, ExitBlocked)
		}
	}
}
