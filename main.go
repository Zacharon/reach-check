// reachcheck answers one question: "I cannot reach port N on this host. Which
// layer is stopping it, and what exactly do I change?"
//
// It is strictly read-only. It never changes a firewall rule, an ACL, a
// container or a service.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

const version = "0.1.0"

const defaultIface = "tailscale0"

const usageText = `reachcheck: which layer is stopping a port, and what to change. Read-only.

Usage:
  reachcheck check <ssh-target> <port> [flags]   run on the client: inspect the host over ssh, then really connect
  reachcheck host <port> [flags]                 run on the host itself: inspect its layers (no connection attempt)
  reachcheck version

Flags for both:
  --proto tcp|udp    protocol (default tcp)
  --from IP          Tailscale IP of the client in question. In check mode it is detected; pass it only if detection fails.
  --iface NAME       Tailscale interface on the host (default tailscale0)
  --json             print the report as JSON (stable shape, see README)

Flags for check:
  --remote-bin PATH  where reachcheck is on the host (default reachcheck/reachcheck, relative to the ssh user's home)
  --dial ADDR        address to connect to, used only when the host could not be asked at all
  --timeout DUR      connection timeout (default 5s)

Exit codes:
  0   reachable: a real connection succeeded and no layer objects (help and version also exit 0)
  1   blocked: a layer was identified as blocking
  2   not determined: a layer could not be read, or nothing was confirmed by a connection
  3   disagreement: the layers and the real connection contradict each other
  64  usage error
`

func main() {
	// Without this, writing to a closed pipe on Linux ends the process with a
	// signal before the failed write can be reported as exit 2.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return ExitUsage
	}
	switch args[0] {
	case "host":
		return cmdHost(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "reachcheck %s (report schema %d)\n", version, SchemaVersion)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	fmt.Fprintf(stderr, "reachcheck: unknown command %q\n\n%s", args[0], usageText)
	return ExitUsage
}

// options are the flags shared by both modes.
type options struct {
	proto, from, iface string
	json               bool
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.proto, "proto", "tcp", "")
	fs.StringVar(&o.from, "from", "", "")
	fs.StringVar(&o.iface, "iface", defaultIface, "")
	fs.BoolVar(&o.json, "json", false, "")
}

// query turns the flags and the port argument into the question to ask.
func (o options) query(portArg string) (query, error) {
	q := query{Proto: o.proto, Iface: o.iface}
	if q.Proto != "tcp" && q.Proto != "udp" {
		return q, fmt.Errorf("--proto must be tcp or udp, not %q", o.proto)
	}
	port, err := strconv.Atoi(portArg)
	if err != nil || port < 1 || port > 65535 {
		return q, fmt.Errorf("%q is not a port number (1-65535)", portArg)
	}
	q.Port = port
	if !validIface(q.Iface) {
		return q, fmt.Errorf("--iface %q is not an interface name", o.iface)
	}
	if o.from != "" {
		if q.From, err = parseAddr(o.from); err != nil {
			return q, fmt.Errorf("--from: %v", err)
		}
	}
	return q, nil
}

func validIface(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func cmdHost(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	var o options
	o.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(pos) != 1 {
		return usageError(stderr, errors.New("host takes exactly one argument: the port"))
	}
	q, err := o.query(pos[0])
	if err != nil {
		return usageError(stderr, err)
	}
	if runtime.GOOS != "linux" {
		return usageError(stderr, errors.New("host mode inspects the Linux machine it runs on. From this machine use: reachcheck check <ssh-target> <port>"))
	}

	exe, err := os.Executable()
	if err != nil {
		exe = "reachcheck"
	}
	q.SudoCmd = sudoCommand(exe, q)

	return emit(buildHostReport(collectHost(q), q), o.json, stdout, stderr)
}

// sudoCommand is the command that repeats this same inspection as root. It
// has to ask the same question, so it carries the peer and the interface.
func sudoCommand(exe string, q query) string {
	cmd := fmt.Sprintf("sudo %s host %d --proto %s", exe, q.Port, q.Proto)
	if q.From.IsValid() {
		cmd += " --from " + q.From.String()
	}
	if q.Iface != defaultIface {
		cmd += " --iface " + q.Iface
	}
	return cmd
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var o options
	o.register(fs)
	cfg := checkConfig{}
	fs.StringVar(&cfg.RemoteBin, "remote-bin", "reachcheck/reachcheck", "")
	fs.StringVar(&cfg.DialAddr, "dial", "", "")
	fs.DurationVar(&cfg.Timeout, "timeout", 5*time.Second, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageError(stderr, err)
	}
	if len(pos) != 2 {
		return usageError(stderr, errors.New("check takes exactly two arguments: the ssh target and the port"))
	}
	cfg.Target = pos[0]
	q, err := o.query(pos[1])
	if err != nil {
		return usageError(stderr, err)
	}
	if cfg.DialAddr != "" {
		if _, err := parseAddr(cfg.DialAddr); err != nil {
			return usageError(stderr, fmt.Errorf("--dial: %v", err))
		}
	}
	if cfg.Timeout <= 0 {
		return usageError(stderr, errors.New("--timeout must be positive"))
	}
	// The peer in question is this machine. Its Tailscale address is detected
	// unless --from says otherwise.
	if !q.From.IsValid() {
		if addr, ok := localTailscaleAddr(); ok {
			q.From = addr
		}
	}

	return emit(buildCheckReport(cfg, q, sshRemote, dialTCP), o.json, stdout, stderr)
}

func emit(r Report, asJSON bool, stdout, stderr io.Writer) int {
	render := renderText
	if asJSON {
		render = renderJSON
	}
	// A report that could not be delivered is not an answer, whatever it said.
	if err := render(stdout, r); err != nil {
		fmt.Fprintln(stderr, "reachcheck: could not write the report:", err)
		return ExitUndetermined
	}
	return r.Verdict.ExitCode
}

// parseArgs parses flags that may come before, between or after the
// positional arguments, which the standard flag package does not do by itself.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func usageError(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stderr, usageText)
		return ExitUsage
	}
	fmt.Fprintf(stderr, "reachcheck: %v\n\nRun `reachcheck help` for usage.\n", err)
	return ExitUsage
}
