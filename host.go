package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Host mode: inspect the machine this program is running on.
//
// collectHost is the only place that touches the system, and everything it
// does is a read: it lists sockets, asks two local Unix-socket APIs, and runs
// `ufw status` and `iptables -S`. buildHostReport turns what was read into the
// four layers and is pure, which is what the tests exercise.

const (
	dockerSock = "/var/run/docker.sock"
	tsSock     = "/var/run/tailscale/tailscaled.sock"
	localAPI   = "http://local-tailscaled.sock/localapi/v0/"
)

// hostInputs is everything read from the host, exactly as it was read.
type hostInputs struct {
	SS     cmdResult
	Docker dockerInput
	Ufw    ufwInput
	TS     tsInput
	Root   bool
}

func collectHost(q query) hostInputs {
	var in hostInputs
	in.Root = os.Geteuid() == 0

	ssProto := "-t"
	if q.Proto == "udp" {
		ssProto = "-u"
	}
	in.SS = runCmd("ss", "-H", "-l", "-n", "-p", ssProto)

	if _, err := os.Stat(dockerSock); errors.Is(err, fs.ErrNotExist) {
		in.Docker.Absent = true
	} else {
		r := unixGet(dockerSock, "http://docker/containers/json?all=1")
		in.Docker.Body = r.Body
		if p := r.problem(); p != "" {
			in.Docker.Err = errors.New(p)
		}
	}

	in.TS.Status = unixGet(tsSock, localAPI+"status?peers=false")
	in.TS.Prefs = unixGet(tsSock, localAPI+"prefs")
	in.TS.Matches, in.TS.Quarantined = readFilter(tsSock)

	in.Ufw.Status = runCmd("ufw", "status", "verbose")
	// The netfilter ruleset only matters, and is only read, when ufw is active.
	if st, err := parseUfwStatus(in.Ufw.Status.Out); in.Ufw.Status.Err == nil && err == nil && st.Active {
		in.Ufw.IptInput = runCmd("iptables", "-S", "INPUT")
		in.Ufw.IptTS = runCmd("iptables", "-S", "ts-input")
	}
	return in
}

// buildHostReport evaluates the four layers from what was read.
func buildHostReport(in hostInputs, q query) Report {
	self := tsSelf(in.TS)
	target := pickTarget(self, q)
	mode, modeKnown := tsNetfilterMode(in.TS)

	// A host socket and a Docker publication are alternative ways to serve a
	// port, so each of those two layers is evaluated knowing about the other.
	covered, coverKnown := socketCoverage(in.SS.Out, cmdError(in.SS), q, target)
	docker := evalDocker(in.Docker, q, target, covered)
	if docker.State == StateBlocked && !coverKnown {
		// Docker's publication does not reach the Tailscale address, but a
		// separate host socket might, and the sockets could not be read. Docker
		// has not been shown to be what blocks.
		fix := docker.Fix
		docker = unknownLayer(LayerDocker,
			docker.Summary+" Whether a separate host socket serves that address instead could not be read, so Docker has not been shown to be what blocks.",
			"the host's listening sockets could not be read (see the listener layer)",
			"Resolve the listener layer first, then run this again.")
		docker.Details = append(docker.Details, "If nothing else serves the port, the change would be: "+fix)
	}
	dockerPublishes := docker.State == StateOpen || docker.State == StateBlocked
	listener := evalListener(in.SS.Out, cmdError(in.SS), q, target, docker, stoppedContainers(in.Docker))
	in.Ufw.TSStopped = !tsRunning(in.TS)
	ufw := evalUfw(in.Ufw, q, target, dockerPublishes, mode, modeKnown)
	if docker.State == StateBlocked && !q.wantV6() {
		// The bypass is a fact about a publication that reaches the address.
		// This one does not, so say what is actually the case.
		ufw.Summary = "Not evaluated as a blocker: Docker publishes this port, but not on this host's Tailscale address (see the Docker layer), so as things stand nothing serves the port there for ufw to decide about."
		ufw.Details = append([]string{"Once the port is published on the Tailscale address, Docker's NAT rules carry it past ufw's port rules, so no ufw change is part of the fix."}, ufw.Details...)
	}
	filter := evalFilter(in.TS, q, target)

	r := Report{
		SchemaVersion: SchemaVersion,
		Mode:          "host",
		Port:          q.Port,
		Proto:         q.Proto,
		Host:          HostInfo{TailscaleIPs: []string{}, Root: in.Root, Version: version},
		Layers:        []Layer{listener, docker, ufw, filter},
		Dial: Dial{
			State:   DialNotRun,
			Summary: "No connection was attempted: that has to come from the client. From the client, run: reachcheck check <ssh-target> " + itoa(q.Port),
		},
	}
	if q.From.IsValid() {
		r.From = q.From.String()
	}
	for _, ip := range self {
		r.Host.TailscaleIPs = append(r.Host.TailscaleIPs, ip.String())
	}
	if target.IsValid() {
		r.Host.DialTarget = target.String()
	}
	r.Verdict = decide(r.Layers, r.Dial)
	return r
}

func cmdError(r cmdResult) error {
	if r.NotFound {
		return errors.New("the program is not installed")
	}
	return r.Err
}

// runCmd runs a read-only command and captures its output. Programs such as
// ufw live in /usr/sbin, which is often missing from a non-root PATH, so
// "not found on PATH" is not taken to mean "not installed".
func runCmd(name string, args ...string) cmdResult {
	path, err := exec.LookPath(name)
	if err != nil {
		path = ""
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
			if _, serr := os.Stat(filepath.Join(dir, name)); serr == nil {
				path = filepath.Join(dir, name)
				break
			}
		}
		if path == "" {
			return cmdResult{NotFound: true}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C") // these tools translate their output
	out, err := cmd.CombinedOutput()
	return cmdResult{Out: string(out), Err: err}
}

// readFilter gets the packet filter tailscaled is enforcing, as a list of
// matches, and the addresses of the peers it quarantines. Nothing else in the
// netmap they come with is looked at.
//
// debug-packet-filter-matches is the obvious place to ask, and the wrong one.
// Since Tailscale 1.100 a changed ACL updates the filter without updating what
// that endpoint returns, which can stay the filter from before the change.
// Releases that do not know current-netmap (before 1.98) do not have that gap.
// Which peers those releases quarantine is not read.
func readFilter(sock string) (apiResult, []netip.Prefix) {
	// Tailscale's debug requests are all POSTs. This one only reads.
	r := unixDo(http.MethodPost, sock, localAPI+"debug?action=current-netmap")
	if r.Err == nil && r.Code == http.StatusBadRequest && bytes.Contains(r.Body, []byte("unknown action")) {
		return unixGet(sock, localAPI+"debug-packet-filter-matches"), nil
	}
	if r.problem() != "" {
		return r, nil
	}
	var netmap struct {
		PacketFilter json.RawMessage
		Peers        []struct {
			Addresses []netip.Prefix
			IsJailed  bool // Tailscale's name for quarantined in its source
		}
	}
	if err := json.Unmarshal(r.Body, &netmap); err != nil {
		return apiResult{Err: fmt.Errorf("unexpected netmap: %w", err)}, nil
	}
	if netmap.PacketFilter == nil {
		return apiResult{Err: errors.New("the netmap has no PacketFilter field")}, nil
	}
	var quarantined []netip.Prefix
	for _, p := range netmap.Peers {
		if p.IsJailed {
			quarantined = append(quarantined, p.Addresses...)
		}
	}
	r.Body = netmap.PacketFilter
	return r, quarantined
}

// unixGet performs one HTTP GET over a Unix socket.
func unixGet(sock, url string) apiResult { return unixDo(http.MethodGet, sock, url) }

func unixDo(method, sock, url string) apiResult {
	client := &http.Client{
		Timeout: 5 * time.Second,
		// A redirect is not an answer. Return it as it is, and let the caller
		// see a status that is not 200.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return apiResult{Err: err}
	}
	resp, err := client.Do(req)
	if err != nil {
		return apiResult{Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return apiResult{Body: body, Code: resp.StatusCode, Err: err}
}
