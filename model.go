package main

import "net/netip"

// SchemaVersion is the version of the --json shape. It changes only when a
// field is removed, renamed or changes meaning. Adding a field does not bump it.
//
// Version 2 (before any release): a blocked layer's "fix" may be empty, which
// happens when the real connection contradicts the layer; dial.state gained
// "mismatch". Version 1 promised a fix for every blocked layer.
const SchemaVersion = 2

// State is the answer one layer gives about one port.
//
// Unknown is a real answer, not an error: it means "this layer could not be
// read". It is never treated as open anywhere in this program.
type State string

const (
	StateOpen          State = "open"           // the layer lets this port through
	StateBlocked       State = "blocked"        // the layer stops this port
	StateUnknown       State = "unknown"        // the layer could not be read or evaluated
	StateNotApplicable State = "not_applicable" // the layer is not in this port's path
)

// Layer names, in the order they are always reported.
const (
	LayerListener = "listener"
	LayerDocker   = "docker"
	LayerUfw      = "ufw"
	LayerFilter   = "tailscale_filter"
)

var layerOrder = []string{LayerListener, LayerDocker, LayerUfw, LayerFilter}

// Layer is the result of inspecting one layer.
type Layer struct {
	Name    string   `json:"name"`
	State   State    `json:"state"`
	Summary string   `json:"summary"`        // one plain sentence
	Details []string `json:"details"`        // supporting facts and hints
	Fix     string   `json:"fix"`            // what to change. Set only when blocked, and empty even then in a disagreement
	Reason  string   `json:"unknown_reason"` // set when unknown: why it could not be read
	Resolve string   `json:"how_to_resolve"` // set when unknown: how to get an answer
}

// Dial states.
const (
	DialConnected = "connected" // the TCP handshake completed
	DialRefused   = "refused"   // the connection was actively refused
	DialTimeout   = "timeout"   // no answer within the timeout
	DialError     = "error"     // the attempt failed in a way that says nothing about the port, or about the peer in question
	DialMismatch  = "mismatch"  // a connection was made, but not along the path the layers describe; not counted
	DialNotRun    = "not_run"   // no attempt was made
)

// Dial is the result of the real connection attempt from the client side.
type Dial struct {
	State     string `json:"state"`
	Target    string `json:"target"`     // address:port that was dialed, or ""
	LocalAddr string `json:"local_addr"` // source address of the connection, or after a failure the one the system would use; "" when not known
	ElapsedMS int64  `json:"elapsed_ms"`
	Summary   string `json:"summary"`
}

// Verdict results and their exit codes.
const (
	ResultReachable       = "reachable"        // exit 0: a real connection succeeded and no layer objects
	ResultBlocked         = "blocked"          // exit 1: a layer was identified as blocking
	ResultUndetermined    = "undetermined"     // exit 2: something needed for an answer is unknown
	ResultOpenUnconfirmed = "open_unconfirmed" // exit 2: every layer is open but no connection was attempted
	ResultDisagreement    = "disagreement"     // exit 3: the layers and the real connection contradict each other

	ExitReachable    = 0
	ExitBlocked      = 1
	ExitUndetermined = 2
	ExitDisagreement = 3
	ExitUsage        = 64
)

// Verdict is the conclusion drawn from the layers and the dial together.
type Verdict struct {
	Result        string   `json:"result"`
	ExitCode      int      `json:"exit_code"`
	BlockingLayer string   `json:"blocking_layer"` // first blocking layer, or ""
	Summary       string   `json:"summary"`
	Fix           string   `json:"fix"`
	UnknownLayers []string `json:"unknown_layers"`
	Notes         []string `json:"notes"`
}

// HostInfo describes the inspected host.
type HostInfo struct {
	TailscaleIPs []string `json:"tailscale_ips"`
	DialTarget   string   `json:"dial_target"` // the host address the layers were evaluated for, or ""
	Root         bool     `json:"root"`        // whether the host inspection ran as root
	Version      string   `json:"version"`     // the reachcheck that inspected the host, or "" when none did
}

// Report is the whole answer. It is exactly what --json prints.
type Report struct {
	SchemaVersion int      `json:"schema_version"`
	Mode          string   `json:"mode"`   // "host" or "check"
	Target        string   `json:"target"` // ssh target in check mode, "" in host mode
	Port          int      `json:"port"`
	Proto         string   `json:"proto"` // "tcp" or "udp"
	From          string   `json:"from"`  // peer address the filter and ufw were evaluated for, or ""
	Host          HostInfo `json:"host"`
	Layers        []Layer  `json:"layers"` // always four, in layerOrder
	Dial          Dial     `json:"dial"`
	Verdict       Verdict  `json:"verdict"`
}

// query is what is being asked of every layer.
type query struct {
	Port    int
	Proto   string     // "tcp" or "udp"
	From    netip.Addr // peer in question; the zero Addr means "not given"
	Iface   string     // Tailscale interface name, normally tailscale0
	SudoCmd string     // the command that re-runs this inspection as root, for hints
}

// label is the port as people say it: "TCP port 8096".
func (q query) label() string {
	if q.Proto == "udp" {
		return "UDP port " + itoa(q.Port)
	}
	return "TCP port " + itoa(q.Port)
}

// wantV6 reports which address family the question is about. Everything is
// evaluated for one family: the family of --from, or IPv4 when none is given.
func (q query) wantV6() bool {
	return q.From.IsValid() && q.From.Is6()
}

func unknownLayer(name, summary, reason, resolve string) Layer {
	return Layer{Name: name, State: StateUnknown, Summary: summary, Details: []string{}, Reason: reason, Resolve: resolve}
}
