package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Check mode: run on the client. It asks the host to inspect itself (by
// running this same program there, in host mode, over ssh), then makes a real
// connection attempt from here and compares the two.
//
// The comparison only means something if both halves describe the same path:
// the report has to be the answer to the question that was asked, and the
// connection has to go from the peer the layers were evaluated for to the
// address they were evaluated for. Each of those is checked, and whatever
// cannot be tied to that path is not counted.

type checkConfig struct {
	Target    string // ssh destination, as you would type it after `ssh`
	RemoteBin string // path of reachcheck on the host; "" means look in the usual places
	DialAddr  string // address to dial when the host could not be asked at all
	Timeout   time.Duration
}

// remoteFunc runs reachcheck on the host. It returns what the host printed
// and the exit status of the remote command, or a description of what went
// wrong when it could not be run.
type remoteFunc func(target, remoteBin string, args []string) (stdout []byte, exit int, problem string)

// dialFunc makes the real connection attempt.
type dialFunc func(addr string, timeout time.Duration) Dial

func buildCheckReport(cfg checkConfig, q query, remote remoteFunc, dial dialFunc) Report {
	args := []string{"host", itoa(q.Port), "--proto", q.Proto, "--iface", q.Iface, "--json"}
	if q.From.IsValid() {
		args = append(args, "--from", q.From.String())
	}

	r := Report{
		SchemaVersion: SchemaVersion,
		Mode:          "check",
		Target:        cfg.Target,
		Port:          q.Port,
		Proto:         q.Proto,
		Host:          HostInfo{TailscaleIPs: []string{}},
	}
	if q.From.IsValid() {
		r.From = q.From.String()
	}

	stdout, exit, problem := remote(cfg.Target, cfg.RemoteBin, args)
	state := hostUnreachable
	var host Report
	switch {
	case problem == "":
		state = hostAnswered
		if host, problem = parseHostReport(stdout, exit, q); problem != "" {
			state = hostRejected
		}
	case len(stdout) > 0:
		state = hostRejected
	}
	if state == hostAnswered {
		r.Layers = host.Layers
		r.Host = host.Host
	} else {
		// Nothing on the host could be read. Every layer is unknown; none is
		// assumed to be open.
		where := cfg.RemoteBin
		if where == "" {
			where = "~/" + remoteFolder + ", or else on the PATH"
		}
		summary := "Not inspected: the host could not be asked."
		if state == hostRejected {
			summary = "Not known: the host answered, and its answer could not be used."
		}
		resolve := fmt.Sprintf("Check that `ssh %s` works without a prompt and that the same build of reachcheck is on the host at %s (copy the Linux build there, or pass --remote-bin).", cfg.Target, where)
		for _, name := range layerOrder {
			r.Layers = append(r.Layers, unknownLayer(name, summary, problem, resolve))
		}
	}

	r.Dial = attempt(cfg, q, state, r.Host.DialTarget, dial)
	r.Verdict = decide(r.Layers, r.Dial)
	if r.Verdict.Result == ResultDisagreement {
		withholdFixes(r.Layers)
	}
	return r
}

// What became of asking the host.
const (
	hostAnswered    = iota // it printed a report that answers the question
	hostUnreachable        // it could not be asked at all (ssh failed, no reachcheck there)
	hostRejected           // it printed something, and that was not a usable report
)

// withholdFixes removes the fix from every blocked layer. It is used when the
// real connection contradicts the layers: a fix for a layer that may not be
// what blocks is how people get sent after the wrong thing.
func withholdFixes(layers []Layer) {
	for i := range layers {
		if layers[i].State == StateBlocked && layers[i].Fix != "" {
			layers[i].Fix = ""
			layers[i].Details = append(layers[i].Details, "Fix withheld: the real connection contradicts this layer, so it has not been shown to be what blocks.")
		}
	}
}

// tailscaleULA is the IPv6 range Tailscale assigns addresses from.
var tailscaleULA = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

func isTailscaleAddr(a netip.Addr) bool { return cgnat.Contains(a) || tailscaleULA.Contains(a) }

// parseHostReport validates what the host printed against the question that
// was asked. Anything unexpected is a problem, never a silently accepted layer.
func parseHostReport(stdout []byte, exit int, q query) (Report, string) {
	var host Report
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &host); err != nil {
		return host, "the host's reachcheck did not print a report: " + firstLine(string(stdout))
	}
	if host.SchemaVersion != SchemaVersion {
		return host, fmt.Sprintf("the host's reachcheck speaks report schema %d and this one speaks %d: install the same build on both", host.SchemaVersion, SchemaVersion)
	}
	// What the host says is only as good as the reachcheck that said it. Up to
	// 1.0.1 it could answer from an ACL that was no longer in force.
	if theirs := host.Host.Version; theirs != version {
		if theirs == "" {
			theirs = "older than 1.0.2"
		}
		return host, fmt.Sprintf("the host's reachcheck is %s and this one is %s: install the same build on both (an old copy in ~/reachcheck hides a newer one on the PATH)", theirs, version)
	}

	// The report must answer the question that was asked.
	wantFrom := ""
	if q.From.IsValid() {
		wantFrom = q.From.String()
	}
	if host.Mode != "host" || host.Port != q.Port || host.Proto != q.Proto || host.From != wantFrom {
		return host, fmt.Sprintf("the host answered a different question (mode %q, %s port %d, peer %q) from the one asked (%s port %d, peer %q)",
			host.Mode, host.Proto, host.Port, host.From, q.Proto, q.Port, wantFrom)
	}
	// The exit status must be the one the report states. A mismatch means the
	// output did not come from a reachcheck run that ended normally.
	if host.Verdict.ExitCode != exit {
		return host, fmt.Sprintf("the remote command exited %d but its report says exit code %d", exit, host.Verdict.ExitCode)
	}
	if host.Dial.State != DialNotRun {
		return host, fmt.Sprintf("the host's report claims a connection attempt (%q), which host mode never makes", host.Dial.State)
	}

	if len(host.Layers) != len(layerOrder) {
		return host, fmt.Sprintf("the host's report has %d layers, expected %d", len(host.Layers), len(layerOrder))
	}
	for i, l := range host.Layers {
		if l.Name != layerOrder[i] {
			return host, fmt.Sprintf("the host's report has layer %q where %q was expected", l.Name, layerOrder[i])
		}
		// A fix belongs to a blocked layer and to nothing else. One on any other
		// layer would be printed as advice nobody worked out.
		switch {
		case (l.State == StateOpen || l.State == StateNotApplicable) && l.Fix == "":
		case l.State == StateBlocked && l.Fix != "":
		case l.State == StateUnknown && l.Fix == "" && l.Reason != "" && l.Resolve != "":
		default:
			return host, fmt.Sprintf("the host's report has an unrecognised or incomplete answer (state %q) for layer %s", l.State, l.Name)
		}
		if l.Summary == "" {
			return host, fmt.Sprintf("the host's report gives no summary for layer %s", l.Name)
		}
		if l.Details == nil {
			host.Layers[i].Details = []string{}
		}
	}

	// The verdict must be the one these layers give. It is worked out again
	// here, so a report cannot carry a conclusion its own layers do not support.
	if want := decide(host.Layers, host.Dial); host.Verdict.Result != want.Result || host.Verdict.ExitCode != want.ExitCode {
		return host, fmt.Sprintf("the host's report concludes %q (exit %d), but its layers give %q (exit %d)",
			host.Verdict.Result, host.Verdict.ExitCode, want.Result, want.ExitCode)
	}

	// The address to dial must be one of the host's own Tailscale addresses,
	// in the family of the question.
	if host.Host.TailscaleIPs == nil {
		host.Host.TailscaleIPs = []string{}
	}
	inFamily := ""
	for _, s := range host.Host.TailscaleIPs {
		addr, err := netip.ParseAddr(s)
		if err != nil || !isTailscaleAddr(addr) {
			return host, fmt.Sprintf("the host's report lists %q among its Tailscale addresses, which is not a Tailscale address", s)
		}
		if inFamily == "" && addr.Is6() == q.wantV6() {
			inFamily = s
		}
	}
	t := host.Host.DialTarget
	if t == "" && inFamily != "" {
		return host, fmt.Sprintf("the host's report lists the Tailscale address %s but names no address to connect to", inFamily)
	}
	if t != "" {
		addr, err := netip.ParseAddr(t)
		listed := false
		for _, s := range host.Host.TailscaleIPs {
			listed = listed || s == t
		}
		if err != nil || !listed || !isTailscaleAddr(addr) || addr.Is6() != q.wantV6() {
			return host, fmt.Sprintf("the host's report names %q as the address to connect to, which is not one of its Tailscale addresses in the family asked about", t)
		}
	}
	return host, ""
}

// attempt makes the real connection, or says exactly why it did not.
//
// The address is the one the layers were evaluated for: the host's own
// Tailscale address, as the host reported it. --dial is used only when the
// host could not be asked at all, where there are no layer answers for the
// connection to contradict. A host that answered with something unusable is a
// different case: its answer was thrown away, and nothing ties the --dial
// address to the machine that gave it, so no connection is made on its behalf.
//
// A successful connection counts only when it left this machine from the peer
// the layers were evaluated for. With no such peer (this machine's Tailscale
// address was not detected and --from was not given) it cannot be tied to the
// layers either, and is not counted. A failed attempt is held to the same rule:
// from another address it may have failed for reasons that peer does not have.
func attempt(cfg checkConfig, q query, state int, hostTarget string, dial dialFunc) Dial {
	if q.Proto == "udp" {
		return Dial{State: DialNotRun, Summary: "No connection was attempted: UDP has no handshake, so an attempt proves nothing either way."}
	}
	hostAsked := state == hostAnswered
	addr, note := hostTarget, ""
	switch {
	case state == hostRejected:
		return Dial{State: DialNotRun, Summary: "No connection was attempted: the host answered, but its answer could not be used (see the layers), so there is no address the layers describe. --dial is used only when the host could not be reached at all."}
	case hostAsked && addr == "":
		return Dial{State: DialNotRun, Summary: "No connection was attempted: the host could not report its Tailscale address, so there is no address the layers describe."}
	case hostAsked && cfg.DialAddr != "" && !sameAddr(cfg.DialAddr, addr):
		note = fmt.Sprintf(" (--dial %s was ignored: the host reported %s as its Tailscale address, and that is what the layers were evaluated for.)", cfg.DialAddr, addr)
	case !hostAsked && cfg.DialAddr == "":
		return Dial{State: DialNotRun, Summary: "No connection was attempted: the host's Tailscale address is not known. Pass --dial <address>."}
	case !hostAsked:
		addr = cfg.DialAddr
		note = " (This is the address given with --dial. The host did not confirm it.)"
	}

	d := dial(net.JoinHostPort(addr, itoa(q.Port)), cfg.Timeout)
	d.Summary += note
	// A connection that left this machine from some other address than the
	// peer the layers were evaluated for went by a different path. It is
	// reported, and not counted as evidence about these layers.
	switch {
	case d.State == DialRefused || d.State == DialTimeout:
		// There is no connection to read the source from, so this is the address
		// the system says it would use.
		switch {
		case !q.From.IsValid():
			d.State = DialError
			d.Summary += " This machine's Tailscale address was not detected, so the layers were not evaluated for any one peer and this is not counted. Is Tailscale running on this machine? If it is, pass --from <this machine's Tailscale IP>."
		case d.LocalAddr != q.From.String():
			d.State = DialError
			d.Summary += fmt.Sprintf(" This machine reaches that address from %s, while the layers were evaluated for the peer %s, so this says nothing about that peer and is not counted.", orUnknown(d.LocalAddr), q.From)
		}
	case d.State != DialConnected:
	case !q.From.IsValid():
		d.State = DialMismatch
		d.Summary = fmt.Sprintf("A connection to %s succeeded from %s, but this machine's Tailscale address was not detected, so the layers were not evaluated for any one peer and the connection cannot be tied to them. It is not counted. Pass --from <this machine's Tailscale IP>.", d.Target, orUnknown(d.LocalAddr))
	case d.LocalAddr != q.From.String():
		d.State = DialMismatch
		d.Summary = fmt.Sprintf("A connection to %s succeeded, but it left this machine from %s while the layers were evaluated for the peer %s. It went by a different path, so it is not counted.", d.Target, orUnknown(d.LocalAddr), q.From)
	}
	return d
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown address"
	}
	return s
}

// sshRemote runs reachcheck on the host through the system's ssh client.
// BatchMode means ssh fails instead of prompting for anything, and
// UpdateHostKeys=no keeps ssh from rewriting the known-hosts file.
func sshRemote(target, remoteBin string, args []string) ([]byte, int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", sshArgs(target, remoteCommand(remoteBin, args))...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	exit := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr) && exitErr.ExitCode() >= 0:
		exit = exitErr.ExitCode()
	default:
		return printedReport(stdout.Bytes()), 0, "ssh could not be run or did not finish: " + err.Error()
	}
	return interpretRemote(stdout.Bytes(), stderr.String(), exit)
}

// remoteFolder is the copy of reachcheck, relative to the ssh user's home, that
// is preferred over one on the PATH.
const remoteFolder = "reachcheck/reachcheck"

// remoteCommand is the command line for the host's shell. Without --remote-bin
// it runs the copy in the ssh user's home, or else the one on the PATH.
func remoteCommand(remoteBin string, args []string) string {
	words := []string{remoteBin}
	if remoteBin == "" {
		words = []string{"sh", "-c", `b=` + remoteFolder + `; [ -x "$b" ] || b=reachcheck; exec "$b" "$@"`, "sh"}
	}
	quoted := make([]string, 0, len(words)+len(args))
	for _, w := range append(words, args...) {
		quoted = append(quoted, shellQuote(w))
	}
	return strings.Join(quoted, " ")
}

// sshArgs is the ssh command line. "--" ends ssh's own options, so a target
// that starts with a dash is not read as one.
func sshArgs(target, remoteCmd string) []string {
	return []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "UpdateHostKeys=no", "--", target, remoteCmd}
}

// interpretRemote decides whether a finished ssh command produced a report.
//
// Host mode always exits 1, 2 or 3 after printing a report: it makes no
// connection, so it never exits 0. Any other exit status (255 is ssh's own
// failure, 127 "command not found", 64 a usage error) means there is no
// report to trust, whatever is on stdout.
//
// When a report was printed all the same, it is returned with the problem, so
// that the caller can tell a host whose answer is thrown away from one that
// could not be asked.
func interpretRemote(stdout []byte, stderr string, exit int) ([]byte, int, string) {
	switch exit {
	case ExitBlocked, ExitUndetermined, ExitDisagreement:
		if len(bytes.TrimSpace(stdout)) == 0 {
			return nil, exit, "the host's reachcheck printed nothing"
		}
		return stdout, exit, ""
	}
	if out := printedReport(stdout); out != nil {
		return out, exit, fmt.Sprintf("the host printed a report, but the command that printed it exited %d, which reachcheck never does after a report", exit)
	}
	msg := firstLine(stderr)
	if msg == "" {
		msg = firstLine(string(stdout))
	}
	if msg == "" {
		msg = "no output"
	}
	return nil, exit, fmt.Sprintf("running reachcheck on the host over ssh failed (exit %d): %s", exit, msg)
}

// reportLike matches what a report looks like, in either form and however much of
// it arrived: a line that opens a JSON object, a field every report starts with,
// or a line of the text report.
var reportLike = regexp.MustCompile(`(?m)^\s*\{|"schema_version"|^reachcheck: |^\s*VERDICT:`)

// printedReport returns stdout when there is a report in it, whole or in part,
// with or without other text around it, and nil otherwise. A host that printed
// one was asked and did answer, whatever went wrong after that. When in doubt it
// did: the cost is a connection that is not made, not one that is believed.
func printedReport(stdout []byte) []byte {
	if reportLike.Match(stdout) {
		return stdout
	}
	return nil
}

// shellQuote quotes one word for the remote POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sameAddr(a, b string) bool {
	x, errX := parseAddr(a)
	y, errY := parseAddr(b)
	return errX == nil && errY == nil && x == y
}

// parseAddr reads an IP address given on the command line.
func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", s)
	}
	return a.Unmap(), nil
}
