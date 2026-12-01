package main

import (
	"bytes"
	"errors"
	"flag"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// optionsFromArgs parses a host-mode argument list the way cmdHost does. The
// check-mode tests use it to stand in for the host.
func optionsFromArgs(o *options, args []string) (query, error) {
	if len(args) == 0 || args[0] != "host" {
		return query{}, errors.New("not a host command")
	}
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	o.register(fs)
	pos, err := parseArgs(fs, args[1:])
	if err != nil {
		return query{}, err
	}
	if len(pos) != 1 {
		return query{}, errors.New("want exactly one port")
	}
	return o.query(pos[0])
}

func TestUsageErrorsExit64(t *testing.T) {
	cases := [][]string{
		{},
		{"frobnicate"},
		{"host"},
		{"host", "notaport"},
		{"host", "0"},
		{"host", "70000"},
		{"host", "22", "--proto", "icmp"},
		{"host", "22", "--from", "not-an-ip"},
		{"host", "22", "--iface", "tailscale0; reboot"},
		{"host", "22", "--no-such-flag"},
		{"host", "22", "23"},
		{"check", "myhost"},
		{"check", "myhost", "22", "--dial", "example.invalid"},
		{"check", "myhost", "22", "--timeout", "0s"},
		{"check", "myhost", "22", "--timeout", "soon"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
		if stdout.Len() != 0 {
			t.Errorf("%v: a usage error wrote to stdout: %q", args, stdout.String())
		}
		if stderr.Len() == 0 {
			t.Errorf("%v: a usage error said nothing", args)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), version) {
		t.Errorf("version: exit %d, output %q", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Exit codes:") {
		t.Errorf("help: exit %d", code)
	}
}

func TestFlagsMayFollowArguments(t *testing.T) {
	for _, args := range [][]string{
		{"host", "8096", "--proto", "udp", "--from", "100.64.0.2", "--json"},
		{"host", "--json", "--proto=udp", "8096", "--from=100.64.0.2"},
		{"host", "--from", "100.64.0.2", "--proto", "udp", "--json", "8096"},
	} {
		var o options
		q, err := optionsFromArgs(&o, args)
		if err != nil {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if q.Port != 8096 || q.Proto != "udp" || q.From != clientV4 || !o.json || q.Iface != "tailscale0" {
			t.Errorf("%v parsed as %+v (json=%v)", args, q, o.json)
		}
	}
}

func TestDialTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen on loopback:", err)
	}
	addr := ln.Addr().String()

	d := dialTCP(addr, 2*time.Second)
	if d.State != DialConnected || d.Target != addr || d.LocalAddr != "127.0.0.1" {
		t.Errorf("dial to a live listener: %+v", d)
	}

	// The same port with nothing listening any more.
	ln.Close()
	d = dialTCP(addr, 5*time.Second)
	if d.State != DialRefused {
		t.Errorf("dial to a closed port: state = %q (%s), want refused", d.State, d.Summary)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassifyDialError(t *testing.T) {
	wrap := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	cases := []struct {
		err  error
		want string
	}{
		{wrap(syscall.ECONNREFUSED), DialRefused},
		{wrap(wsaEConnRefused), DialRefused},
		{wrap(syscall.ETIMEDOUT), DialTimeout},
		{wrap(wsaETimedOut), DialTimeout},
		{wrap(timeoutErr{}), DialTimeout},
		// Not evidence about the port: must not be read as "blocked".
		{wrap(syscall.ENETUNREACH), DialError},
		{wrap(syscall.EHOSTUNREACH), DialError},
		{&net.DNSError{Err: "no such host", Name: "example.invalid", IsNotFound: true}, DialError},
		{errors.New("something else"), DialError},
	}
	for _, c := range cases {
		if got := classifyDialError(c.err); got != c.want {
			t.Errorf("classify(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
