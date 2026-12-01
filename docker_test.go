package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestDockerLayer(t *testing.T) {
	in := dockerInput{Body: []byte(fixture(t, "docker_containers.json"))}

	cases := []struct {
		name   string
		port   int
		proto  string
		target netip.Addr
		want   State
		says   string
	}{
		{"published on the Tailscale address", 7000, "tcp", hostV4, StateOpen, "web"},
		{"published on every interface", 8081, "tcp", hostV4, StateOpen, "everywhere"},
		{"published on loopback only", 7001, "tcp", hostV4, StateBlocked, "only on 127.0.0.1"},
		{"exposed inside Docker but not published", 5432, "tcp", hostV4, StateNotApplicable, "No running container"},
		{"not published at all", 8096, "tcp", hostV4, StateNotApplicable, "No running container"},
		{"UDP publication", 53, "udp", hostV4, StateOpen, "dns"},
		{"same number, other protocol", 53, "tcp", hostV4, StateNotApplicable, ""},
		{"specific address, Tailscale address unknown", 7000, "tcp", netip.Addr{}, StateUnknown, ""},
		{"every interface, Tailscale address unknown", 8081, "tcp", netip.Addr{}, StateOpen, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := ask(c.port)
			q.Proto = c.proto
			l := evalDocker(in, q, c.target, false)
			wantState(t, l, c.want)
			wantContains(t, l.Summary, c.says)
		})
	}
}

func TestDockerPublishedSaysUfwIsBypassed(t *testing.T) {
	in := dockerInput{Body: []byte(fixture(t, "docker_containers.json"))}
	l := evalDocker(in, ask(7000), hostV4, false)
	if !strings.Contains(strings.Join(l.Details, "\n"), "bypass ufw") {
		t.Errorf("a published port must say it bypasses ufw; details: %v", l.Details)
	}
}

func TestDockerLoopbackFixIsSpecific(t *testing.T) {
	in := dockerInput{Body: []byte(fixture(t, "docker_containers.json"))}
	l := evalDocker(in, ask(7001), hostV4, false)
	wantState(t, l, StateBlocked)
	for _, want := range []string{`"127.0.0.1:7001:8080"`, `"100.64.0.1:7001:8080"`, "docker compose up -d", "logs"} {
		wantContains(t, l.Fix, want)
	}
}

func TestDockerCannotBeRead(t *testing.T) {
	// No socket at all: Docker plays no part. That is a known answer.
	wantState(t, evalDocker(dockerInput{Absent: true}, ask(7000), hostV4, false), StateNotApplicable)

	// A socket that cannot be read is unknown, not "nothing published".
	denied := dockerInput{Err: errors.New("dial unix /var/run/docker.sock: connect: permission denied")}
	wantState(t, evalDocker(denied, ask(7000), hostV4, false), StateUnknown)

	wantState(t, evalDocker(dockerInput{Body: []byte(`{"message":"not a list"}`)}, ask(7000), hostV4, false), StateUnknown)
	wantState(t, evalDocker(dockerInput{Body: []byte(`<html>`)}, ask(7000), hostV4, false), StateUnknown)

	odd := `[{"Names":["/odd"],"State":"running","Ports":[{"IP":"not-an-ip","PrivatePort":80,"PublicPort":7000,"Type":"tcp"}]}]`
	wantState(t, evalDocker(dockerInput{Body: []byte(odd)}, ask(7000), hostV4, false), StateUnknown)
}
