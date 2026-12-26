package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Layer 2: is the port published by a Docker container, and to which host
// address?
//
// Source: the Docker Engine API on its Unix socket, GET /containers/json?all=1.
// It returns structured port bindings, so nothing has to be scraped from
// `docker ps` text:
//
//	{"Names":["/web"],"State":"running","HostConfig":{"NetworkMode":"web_default"},
//	 "Ports":[{"IP":"0.0.0.0","PrivatePort":3000,"PublicPort":3001,"Type":"tcp"}]}
//
// A port entry without PublicPort is only exposed inside Docker, not published.

type dockerContainer struct {
	Names []string
	State string
	Ports []struct {
		IP          string
		PrivatePort int
		PublicPort  int
		Type        string
	}
	HostConfig struct {
		NetworkMode string
	}
}

func (c dockerContainer) name() string {
	if len(c.Names) == 0 {
		return "(unnamed)"
	}
	return strings.TrimPrefix(c.Names[0], "/")
}

// dockerInput is what was read from the Docker socket.
type dockerInput struct {
	Body   []byte
	Err    error // the socket exists but could not be read
	Absent bool  // there is no Docker socket at the default path
}

// parseContainers reads the container list. A response that is not a list,
// or a container without a state, is an error rather than "no containers".
func parseContainers(body []byte) ([]dockerContainer, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		return nil, fmt.Errorf("expected a list of containers, got: %s", firstLine(string(body)))
	}
	var containers []dockerContainer
	if err := json.Unmarshal(body, &containers); err != nil {
		return nil, err
	}
	for _, c := range containers {
		if c.State == "" {
			return nil, fmt.Errorf("container %s has no state", c.name())
		}
		// Docker always gives a port entry its container port and protocol.
		// An entry without them is not one this tool can match against a port.
		for _, p := range c.Ports {
			proto := strings.ToLower(p.Type)
			if p.PrivatePort < 1 || p.PrivatePort > 65535 || p.PublicPort < 0 || p.PublicPort > 65535 ||
				(proto != "tcp" && proto != "udp" && proto != "sctp") {
				return nil, fmt.Errorf("container %s has an incomplete port entry (container port %d, protocol %q)", c.name(), p.PrivatePort, p.Type)
			}
		}
	}
	return containers, nil
}

// evalDocker answers layer 2. target is this host's Tailscale address in the
// family being checked, or the zero Addr when Tailscale could not be read.
// hostSocketCovers says whether a host socket already serves the port on that
// address: then a Docker publication on some other address is a separate
// matter and not in this port's path.
func evalDocker(in dockerInput, q query, target netip.Addr, hostSocketCovers bool) Layer {
	l := Layer{Name: LayerDocker, Details: []string{}}
	const look = "To look yourself: docker ps --format '{{.Names}}\\t{{.Ports}}'"
	if in.Absent {
		l.State = StateNotApplicable
		l.Summary = "No Docker daemon answers at /var/run/docker.sock, the default socket, so no container publishes this port through it."
		l.Details = append(l.Details, "Only the default socket is checked. A rootless or relocated Docker daemon is not seen.")
		return l
	}
	if in.Err != nil {
		return unknownLayer(LayerDocker,
			"Docker's published ports could not be read.",
			"reading the Docker socket failed: "+firstLine(in.Err.Error()),
			"Run as a member of the docker group or as root. "+look)
	}
	containers, err := parseContainers(in.Body)
	if err != nil {
		return unknownLayer(LayerDocker,
			"Docker's answer could not be understood.",
			"unexpected response from the Docker API: "+err.Error(),
			look)
	}

	type publication struct {
		container   string
		ip          string
		privatePort int
		reachable   bool // published on an address that covers target
		undecided   bool // cannot tell whether it covers target
	}
	var pubs []publication
	var hostNet []string
	for _, c := range containers {
		if c.State != "running" {
			continue
		}
		if c.HostConfig.NetworkMode == "host" {
			hostNet = append(hostNet, c.name())
		}
		for _, p := range c.Ports {
			if p.PublicPort != q.Port || !strings.EqualFold(p.Type, q.Proto) {
				continue
			}
			pub := publication{container: c.name(), ip: p.IP, privatePort: p.PrivatePort}
			ip, err := netip.ParseAddr(p.IP)
			switch {
			case err != nil:
				return unknownLayer(LayerDocker,
					"Docker's answer could not be understood.",
					fmt.Sprintf("container %s publishes port %d on an address this tool cannot read: %q", pub.container, q.Port, p.IP),
					"To look yourself: docker port "+pub.container)
			case ip.IsUnspecified() && ip.Is6() == q.wantV6():
				pub.reachable = true // every address of the family being checked
			case ip.IsUnspecified() && ip.Is6():
				// "::" for an IPv4 question. Whether an IPv6 wildcard also
				// takes IPv4 depends on the host, so this is not decided here.
				pub.undecided = true
			case ip.IsUnspecified(), ip.IsLoopback():
				// "0.0.0.0" for an IPv6 question, or loopback: does not cover.
			case !target.IsValid():
				pub.undecided = true
			default:
				pub.reachable = ip.Unmap() == target
			}
			pubs = append(pubs, pub)
		}
	}

	if len(pubs) == 0 {
		l.State = StateNotApplicable
		l.Summary = fmt.Sprintf("No running container publishes %s.", q.label())
		if len(hostNet) > 0 {
			l.Details = append(l.Details, "Containers using host networking, whose ports are ordinary host listeners and not Docker-published ports: "+strings.Join(hostNet, ", "))
		}
		return l
	}

	var reachable, undecided bool
	first := pubs[0]
	for _, p := range pubs {
		l.Details = append(l.Details, fmt.Sprintf("Container %s publishes host %s to container port %d", p.container, net.JoinHostPort(p.ip, itoa(q.Port)), p.privatePort))
		reachable = reachable || p.reachable
		undecided = undecided || p.undecided
	}
	for _, p := range pubs {
		if p.reachable {
			first = p
			break
		}
	}
	bypass := "Docker-published ports bypass ufw: Docker's own NAT rules carry the traffic, so ufw allow and deny rules for this port have no effect. This is Docker's default behaviour and was not read from the ruleset."
	if q.wantV6() {
		bypass = "Whether ufw applies to this port's IPv6 traffic was not read. Docker forwards it past ufw when the container has an IPv6 address. Otherwise a proxy of Docker's on the host answers, and ufw's rules do apply."
	}

	switch {
	case reachable:
		l.State = StateOpen
		l.Summary = fmt.Sprintf("Container %s publishes %s on %s, which covers this host's Tailscale address.", first.container, q.label(), first.ip)
		l.Details = append(l.Details, bypass)
	case undecided:
		// This comes before the host-socket case on purpose. If the publication
		// does cover the address, Docker's NAT takes the traffic whether or not
		// a host socket is there too, so the socket does not settle it.
		for _, p := range pubs {
			if p.undecided {
				first = p
				break
			}
		}
		return unknownLayer(LayerDocker,
			fmt.Sprintf("Container %s publishes %s on %s, and it could not be established whether that covers this host's Tailscale address.", first.container, q.label(), first.ip),
			"the publication's address could not be compared with this host's Tailscale address",
			"Compare `docker port "+first.container+"` with `tailscale ip`.")
	case hostSocketCovers:
		// Published somewhere else, and a host socket serves the Tailscale
		// address itself. Docker is not how this port is reached.
		l.State = StateNotApplicable
		l.Summary = fmt.Sprintf("Container %s publishes %s on %s only. That is not this host's Tailscale address, which a separate host socket serves, so Docker is not in this port's path.", first.container, q.label(), first.ip)
	default:
		l.State = StateBlocked
		l.Summary = fmt.Sprintf("Container %s publishes %s only on %s, which is not this host's Tailscale address.", first.container, q.label(), first.ip)
		tsAddr := "<this host's Tailscale IP>"
		if target.IsValid() {
			tsAddr = target.String()
		}
		l.Fix = fmt.Sprintf("In the Compose file of container %s, change the port mapping %s to %s, then run `docker compose up -d` in that stack's directory. (%s would publish it on every address this host has, a public one included.)",
			first.container,
			composeMapping(first.ip, q, first.privatePort),
			composeMapping(tsAddr, q, first.privatePort),
			composeMapping("", q, first.privatePort))
		l.Details = append(l.Details, bypass)
	}
	return l
}

// composeMapping writes a Compose "ports:" entry: "host-ip:host-port:container-port",
// with an IPv6 host address in brackets and "/udp" for UDP.
func composeMapping(hostIP string, q query, privatePort int) string {
	m := fmt.Sprintf("%d:%d", q.Port, privatePort)
	if hostIP != "" {
		if strings.Contains(hostIP, ":") {
			hostIP = "[" + hostIP + "]"
		}
		m = hostIP + ":" + m
	}
	if q.Proto == "udp" {
		m += "/udp"
	}
	return `"` + m + `"`
}

// stoppedContainers names the containers that exist but are not running. When
// nothing is listening on a port, one of them is often the reason.
func stoppedContainers(in dockerInput) []string {
	if in.Absent || in.Err != nil {
		return nil
	}
	containers, err := parseContainers(in.Body)
	if err != nil {
		return nil
	}
	var names []string
	for _, c := range containers {
		if c.State != "running" {
			names = append(names, c.name())
		}
	}
	return names
}
