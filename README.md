# reachcheck

A port on your server works locally but not over Tailscale. The listener,
Docker, ufw or the Tailscale ACL can each be what stops it, and none of them
says so. `reachcheck` reads all four, makes one real connection, and names the
first one that blocks, with what to change. It only reads: it never changes a
rule, a container or a service.

On the Linux host ([other systems and checksums](#install)):

```sh
curl -fsSLo reachcheck https://github.com/Zacharon/reach-check/releases/latest/download/reachcheck-linux-amd64 && sudo install reachcheck /usr/local/bin/
```

What it says about a port the ACL does not include. ufw denies the port too, and is not the problem:

```text
$ reachcheck check root@myhost 9000
reachcheck: TCP port 9000 on root@myhost (100.64.0.1), asked for peer 100.64.0.2

  1. Listener           OPEN     A service is listening on TCP port 9000 at an address that covers this host's Tailscale address 100.64.0.1.
       - Listening on 0.0.0.0:9000 (all IPv4 interfaces), process python3
  2. Docker publishing  N/A      No running container publishes TCP port 9000.
  3. ufw                N/A      Not in the path: Tailscale's own ts-input chain accepts everything arriving on tailscale0 before ufw sees it.
       - ufw's own rules would deny TCP port 9000 in on tailscale0 (no rule matches, and the default incoming policy is deny), but those rules are never consulted for this traffic.
       - Read from the live ruleset: the first rule of INPUT jumps to ts-input, ahead of ufw's chains, and ts-input has `-i tailscale0 -j ACCEPT`.
  4. Tailscale filter   BLOCKED  The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
       Fix: The access policy on this tailnet's control server, https://172.17.0.1:8443 (with headscale: edit the policy file and reload headscale). Add a rule that lets the client reach this host on tcp port 9000, for example {"action": "accept", "proto": "tcp", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]} (use the tag, user or host alias your policy normally uses in place of the addresses). Save it; the node gets the new filter within seconds. Then run this again.
       - No peer at all is allowed to reach TCP port 9000 on this node.
  5. Real connection    TIMEOUT  Connection to 100.64.0.1:9000 got no answer within 5s.

VERDICT: BLOCKED
  Blocked at the Tailscale packet filter (ACL). The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
  Fix: The access policy on this tailnet's control server, https://172.17.0.1:8443 (with headscale: edit the policy file and reload headscale). Add a rule that lets the client reach this host on tcp port 9000, for example {"action": "accept", "proto": "tcp", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]} (use the tag, user or host alias your policy normally uses in place of the addresses). Save it; the node gets the new filter within seconds. Then run this again.
  - The real connection attempt failed too, which fits: Connection to 100.64.0.1:9000 got no answer within 5s. That does not by itself prove this layer is the cause.
  (exit code 1)
```

This is real output. For every change, [CI](.github/workflows/ci.yml) sets up a
host with ufw, Docker and a two-node tailnet, asks this question from the second
node, and fails if the answer differs from the text above by a character. That
tailnet runs on headscale, so the fix names its server; on Tailscale's own it
links to the admin console.

## Run it

On the host, as root. Only root can read ufw's rules, and only root or the
Tailscale operator user can read Tailscale's packet filter.

```sh
sudo reachcheck host 8080 --from 100.64.0.2   # your client's address: `tailscale ip -4` on it
```

That reads the four layers and connects to nothing. To add the real connection,
install reachcheck on the client as well and run it there. It asks the host over
`ssh`, which has to work without a password prompt, and then connects:

```sh
reachcheck check root@myhost 8080
```

Without root both still run. A layer that could not be read says `unknown` and
how to find out, and never counts as open.

## Who wrote this

An AI model (Claude, from Anthropic) wrote the code, the tests and this README
under the owner's direction. The owner set the goal and the rules in
[DIRECTION.md](DIRECTION.md) and [AGENTS.md](AGENTS.md) and did not hand-write
the code. A second AI model from a different provider (Codex, from OpenAI)
reviewed it twice: once in full, and once to check the repairs made after the
first review. The second review found more, including two ways the tool could
still say `reachable` without proof. Those were repaired too. Each of those
last repairs has a test that fails when the repair is removed, but no second
party has read them. The same goes for the CI host and the bugs it found, which
came later. The findings of both reviews, the bugs, and what was done about each
are in [EVIDENCE.md](EVIDENCE.md).

## Install

Each [release](https://github.com/Zacharon/reach-check/releases) has binaries
for Linux (amd64 and arm64), macOS (arm64) and Windows (amd64). The host has to
be Linux; the client can be any of them. Rename the file to `reachcheck` (or
`reachcheck.exe`).

To check a download, get `SHA256SUMS` from the same release, keep the file's
original name, and run `sha256sum --check --ignore-missing SHA256SUMS`.
From v1.0.2 on, GitHub builds the files, and
`gh attestation verify <file> --repo Zacharon/reach-check` proves that a file
came from this repository.

With Go 1.27.4 or newer:

```sh
go install github.com/Zacharon/reach-check@latest
```

This works from v1.0.1 on. v1.0.0 declared a module path that `go install`
cannot fetch. Go names the installed binary after the repository, so it arrives
as `reach-check`; rename it to `reachcheck` if you want the commands here to
match.

## What it checks

| # | Layer | Question | Source | Needs root |
|---|---|---|---|---|
| 1 | Listener | Is anything listening on the port, and on which address? | `ss -H -l -n -p` | no |
| 2 | Docker publishing | Does a container publish the port, and to which host address? | Docker Engine API on `/var/run/docker.sock` | root or the docker group |
| 3 | ufw | Does ufw allow the port in on the Tailscale interface, and does ufw see that traffic at all? | `ufw status verbose`, `iptables -S INPUT`, `iptables -S ts-input` | **yes** |
| 4 | Tailscale filter (ACL) | Does this node's packet filter accept the port from the client? | tailscaled LocalAPI on its Unix socket | root or the Tailscale operator user |
| 5 | Real connection | Does a TCP connection from the client succeed? | one TCP handshake, closed at once | no |

Each layer answers `open`, `blocked`, `not_applicable` or `unknown`.

## The two commands

`host` inspects the machine it runs on and makes no connection. `check` runs on
the client and does both: it runs `reachcheck host` on the other machine over
`ssh`, then connects from here. `reachcheck help` lists every flag, and `--json`
prints either report as data.

On the host, `check` runs `~/reachcheck/reachcheck` of the ssh user if that
exists, and otherwise the `reachcheck` on the PATH. `--remote-bin` names another
place. Both machines need the same version: what another version says is thrown
away, because the mistakes fixed since would be in it.

`check` finds your client's own Tailscale address and asks the host about that
peer. Pass `--from <ip>` if detection fails. It then connects to the host's own
Tailscale address, as the host reported it. A connection only counts if it
leaves your machine from that same client address; one that took another route
(over the LAN, say) is shown as `mismatch` and not counted. A failed attempt from
another address is shown as `error` and not counted either. If the client's
address is not detected and you give no `--from`, no connection is counted at
all, because the layers were not evaluated for any one peer.

`--dial <ip>` is for one case only: the host could not be reached over `ssh`, or
has no `reachcheck` on it. The tool then connects to the address you gave and
says the host did not confirm it. All four layers stay `unknown`, and
`reachable` means only that this address answered on this port. `--dial` is not
used when the host did answer, including when its answer was rejected.

## Reading the result

A layer state:

| State | Meaning |
|---|---|
| `open` | The layer lets the port through. |
| `blocked` | The layer stops the port. The layer names a fix. |
| `not_applicable` | The layer is not in this port's path (ufw for a Docker-published port, Docker for a port no container publishes). |
| `unknown` | The layer could not be read or evaluated. The layer gives the reason and how to get an answer. |

The verdict, and the exit code that goes with it:

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `reachable` | A real connection succeeded and no layer reports a block. |
| 1 | `blocked` | A layer blocks. The verdict names the first one and its fix, and lists any others. Other layers may still be `unknown`; the verdict lists those too. |
| 2 | `undetermined` | A layer has no answer, no layer blocks, and no counted connection settles it. |
| 2 | `open_unconfirmed` | No layer blocks and none is unknown, but no connection was counted: none was attempted (`host` mode, UDP), or the attempt ended as `error` or `mismatch`. |
| 3 | `disagreement` | The layers and the real connection contradict each other. |
| 64 | (usage error) | Bad arguments. Nothing was checked; the message goes to stderr. |

Three rules hold in every case. One test checks the verdict logic over all
1,536 combinations of four layer states and six connection outcomes. Separate
tests cover what that one cannot: that a connection is only counted along the
path the layers describe, and that fixes are withheld in a disagreement.

- **For a report, exit 0 requires a real successful connection** from the
  peer the layers were evaluated for. `host` mode makes none, so it does not
  exit 0. (`help` and `version` exit 0; they report nothing.)
- **An unknown layer does not count as open.** Without a successful
  connection it makes the verdict `undetermined`. With one, the verdict is
  `reachable` and the report still lists the layer as unknown.
- **The tool does not settle a contradiction.** If a layer says `blocked` and
  the connection succeeds, or every layer says open and the connection fails,
  the verdict is `disagreement`. No fix is offered then: the verdict has none,
  and the contradicted layer's own fix is withheld from the text and the JSON.

Layers are reported in the order 1 to 4 above, and "the first layer that
blocks" follows that order. A packet meets them the other way round (Tailscale
filter, then netfilter, then the socket), so fix every layer the verdict lists.

## JSON

`--json` prints the same report the text output is rendered from, on stdout.
The exit code is the same in both modes. `schema_version` is `2`; it changes
only when a field is removed, renamed or redefined. Version 1 was never
released. It promised a `fix` on every blocked layer, which stopped being true
when fixes began to be withheld in a disagreement. Every key below is always
present, lists are never `null`, and unused strings are `""`.

```jsonc
{
  "schema_version": 2,
  "mode": "check",              // "check" or "host"
  "target": "myhost",           // ssh target in check mode, "" in host mode
  "port": 8080,
  "proto": "tcp",               // "tcp" or "udp"
  "from": "100.64.0.2",         // peer the filter and ufw were evaluated for, or ""
  "host": {
    "tailscale_ips": ["100.64.0.1", "fd7a:115c:a1e0::1"],
    "dial_target": "100.64.0.1", // host address the layers were evaluated for, or ""
    "root": false,               // whether the host inspection ran as root
    "version": "1.0.2"           // the reachcheck that inspected the host, or ""
  },
  "layers": [                   // always four, in this order:
    {                           // listener, docker, ufw, tailscale_filter
      "name": "listener",
      "state": "open",          // open | blocked | unknown | not_applicable
      "summary": "one sentence",
      "details": ["supporting facts and hints"],
      "fix": "",                // set only when state is blocked, and "" even then when the verdict is disagreement
      "unknown_reason": "",     // set when state is unknown
      "how_to_resolve": ""      // set when state is unknown
    }
  ],
  "dial": {
    "state": "connected",       // connected | refused | timeout | error | mismatch | not_run
    "target": "100.64.0.1:8080",
    "local_addr": "100.64.0.2", // its source address; after a failure, the one the system would use
    "elapsed_ms": 5,
    "summary": "one sentence"
  },
  "verdict": {
    "result": "reachable",      // reachable | blocked | undetermined | open_unconfirmed | disagreement
    "exit_code": 0,
    "blocking_layer": "",       // first blocking layer's name when result is blocked
    "summary": "one sentence",
    "fix": "",                  // the first blocker's fix when result is blocked
    "unknown_layers": [],       // names of layers with no answer
    "notes": []
  }
}
```

`refused` and `timeout` both mean the connection failed. `error` means the
attempt failed in a way that says nothing about the port (no route, for example)
or about the peer (it left from another address). `mismatch` means a connection succeeded but cannot be tied to the
path the layers describe: it left the client from an address other than
`from`, or `from` is empty. The verdict treats `error` and `mismatch` like
`not_run`.

In `check` mode the client validates the host's report before using it: same
version of reachcheck and of the schema; same port, protocol and peer as were asked; four layers in
order with known states; a `fix` on blocked layers and on no others; an exit
status that matches the report; a verdict that is the one those layers give
(the client works it out again); and a `dial_target` that is one of the host's
own Tailscale addresses. A report that fails any of these is discarded, all
four layers become `unknown`, and no connection is attempted, with or without
`--dial`.

Three files under `testdata/` (`golden_*.json`) pin this shape byte for byte.

## Three facts the layers rest on

**Docker-published ports bypass ufw.** Docker's NAT rules carry the traffic
through the FORWARD chain, and ufw's port rules sit on INPUT. When a container
publishes the port on the address in question, layer 3 reports `not_applicable`
and says so. This is Docker's default behaviour. The tool does not read it from
the ruleset, and it does not hold on a host where Docker runs with its iptables
management turned off. In CI a published port with a `ufw deny` rule on it
answers over the tailnet, with Tailscale's own chains switched off so that they
cannot be the reason.

That is IPv4. Docker forwards IPv6 past ufw only to a container that has an IPv6
address, and on its default networks none has. A proxy of Docker's on the host
then takes the connection, and ufw does see that: in CI the same `ufw deny` rule
stops an IPv6 peer. So for an IPv6 peer layer 3 goes by ufw's own rules, and is
`unknown` when they do not allow the port.

When a container publishes the port somewhere else only (on loopback, say) and
nothing else serves it, the Docker layer is `blocked`. For an IPv4 peer layer 3 is
still `not_applicable`, but for a different reason, which it states: nothing serves
the port on the Tailscale address for ufw to decide about, and once the mapping
is fixed Docker's NAT carries the traffic past ufw. If the host's sockets could
not be read, the tool cannot tell whether something else serves the port, and
the Docker layer is `unknown` instead of `blocked`.

**Tailscale usually takes its traffic before ufw sees it.** With Tailscale's
netfilter mode on (the default), tailscaled inserts a jump to its own `ts-input`
chain at the top of INPUT, and that chain accepts everything arriving on
`tailscale0`. ufw's chains come after. A `ufw deny` then has no effect on
Tailscale traffic, and "open the port in ufw" fixes nothing. This comes from
[Tailscale's
source](https://github.com/tailscale/tailscale/blob/main/util/linuxfw/iptables_runner.go),
and in CI a port with a `ufw deny` rule answers over the tailnet while the same
port times out on the host's LAN address.

The tool does not assume it. When ufw's own rules allow the port, layer 3 is
`open` and the chains are not consulted. When they do not, the tool reads the
live chains as root with `iptables -S` and answers only the two layouts it can
be sure of. If the first rule of INPUT is a plain jump to `ts-input`, ufw's
chains follow, and `ts-input` accepts `tailscale0`, ufw is `not_applicable`. If
INPUT holds ufw's chains and no jump to `ts-input` while Tailscale is running,
ufw's own answer stands, and a deny is `blocked`. Any other layout is `unknown`:
a jump that is not first, a jump with a condition on it, a rule carrying a
quoted comment, or a rule in `ts-input` the tool does not recognise. It does not
work out what such rules do to a packet. Without root it says `unknown` and
mentions the netfilter mode as a hint.

**tailscaled's own PeerAPI port is not governed by the filter list.** A sweep of
every listening port on a real host found one port where the filter list had no
rule and a connection succeeded anyway. The port was tailscaled's own
peer-to-peer service, which Tailscale admits through a hook inside tailscaled.
The tool reported a `disagreement` at the time. Where the list has no rule for
that port, the filter layer now answers `unknown` instead of `blocked`. The CI
host shows the same: no rule, and the connection succeeds.

## What was verified, and how

Three kinds of evidence, kept apart. [EVIDENCE.md](EVIDENCE.md) has every case
run on the CI host and what came back, and a summary of the rest.

- **CI host**: the `real-host` job, for every pull request and every push to
  `main`. A GitHub-hosted Ubuntu 24.04 machine with ufw on, Docker, and Tailscale
  1.106.6, on a two-node tailnet run by headscale 0.29.9. ufw and Docker are the
  runner image's own, 0.36.2 and 28.0.4 when this was written. The client is the
  second node. Every attempt that connects, is refused or times out is made a
  second time with `curl`, and the two have to agree. Where the tool prints a
  command, an ACL rule or a port mapping, the job applies that text and checks
  that the port then answers. [`e2e/`](e2e) has the scripts.
- **Owner's host**: one run by hand on 2026-11-19, against a Linux host
  (Tailscale 1.104.7, Docker, ufw active, no root) from a Windows client.
- **Fixtures**: `go test` with the synthetic files in `testdata/`.

| Behaviour | CI host | Owner's host | Fixtures |
|---|---|---|---|
| Listener: all interfaces, Tailscale address, loopback only, nothing listening | yes | yes | yes |
| Docker: published on the Tailscale address, on loopback only, not published | yes | yes | yes |
| Docker: published on every interface | yes | no | yes |
| Docker: userland proxy off | yes | no | yes |
| ufw: `unknown` without root, with the reason and the sudo command | yes | yes | yes |
| ufw: denied by default policy, denied by a rule, allowed by a rule, `LIMIT`, application profile | yes | no | yes |
| ufw: a rule for a source address, for `tailscale+`, or for a profile with the word ALLOW in its name | yes | no | yes |
| ufw: allowed by default policy; rules for a destination address, a port range or a port list | **no** | no | yes |
| ufw: an IPv6 peer, denied by its address or in front of Docker's proxy, is never called open | yes | no | yes |
| ufw: bypassed by Tailscale's chain, bypassed by Docker | yes | no | yes |
| ufw: a hand-written rule with a quoted comment ahead of Tailscale's chain is `unknown` | yes | no | yes |
| ufw: a conditional jump to Tailscale's chain is `unknown` | **no** | no | yes |
| Tailscale filter: accepts, rejects | yes | yes | yes |
| Tailscale filter: follows an ACL change, access given and access taken away | yes | no | yes |
| Tailscale filter: read from a release before 1.98, which is asked another way | once, with 1.96.4 | no | yes |
| Tailscale filter: unreadable (HTTP 403), shields-up, Tailscale stopped, tailscaled not running | yes | no | yes |
| Tailscale filter: rules by node capability, a quarantined peer, a filter that tailnet lock rejects | **no** | no | yes |
| Real connection: connected, refused, timeout | yes | yes | yes |
| Every verdict, with its exit code | yes | yes | yes |
| Verdict `disagreement`: every layer open, connection fails | yes | no | yes |
| Verdict `disagreement`: a layer blocks, connection succeeds | **no** | once, see above | yes |
| IPv6 peer; UDP (layers only) | a few cases each | one case each | yes |
| The host cannot be asked: ssh fails, or there is no `reachcheck` on it | yes | yes | yes |
| A host report is rejected, and `--dial` is not used then: it answers a different question, comes with the wrong exit status, or says it is from another version | yes | no | yes |
| A host report that is inconsistent with itself is rejected | **no** | no | yes |
| An attempt from another address than the peer asked about is not counted, whether it connects or fails | yes | no | yes |
| With no peer named, no connection is counted | **no** | no | yes |
| Nothing on the host changes: iptables, ufw, Tailscale's settings, containers | yes | no | no |

CI does not use Tailscale's own control plane. That was last done on the owner's
host.

## Limits

- **ufw needs root.** Unprivileged, layer 3 is `unknown`.
- **Only ufw is read.** firewalld, hand-written nftables or iptables rules and
  Docker's `DOCKER-USER` chain are not inspected. If one of them blocks, the
  layers say open, the connection fails, and the verdict is `disagreement`. In
  CI a DROP in `DOCKER-USER` does that with Tailscale's netfilter mode off. With
  the mode on, the same rule does not stop tailnet traffic there, because
  Tailscale's forward chain comes before Docker's.
- **ufw rules the tool cannot evaluate make layer 3 `unknown` when they could
  change the answer:** a rule that names a source port, for example. Such a
  rule is passed over only when its action is known and agrees with the outcome
  anyway, so that matching or not makes no difference. For an IPv6 peer the
  tool does not read `ip6tables`, so a ufw deny is `unknown` there too.
- **`--dial` connects to an address the host did not confirm.** It is used
  only when the host could not be asked, and the report says so.
- **Rules in ufw's `before.rules` are not seen at all.** They do not appear in
  `ufw status`. A custom drop there can block a port that layer 3 calls `open`.
- **A ufw `LIMIT` rule counts as allow.** The summary says it is rate-limited.
- **The Docker bypass is assumed from Docker's defaults,** as described above.
- **The Tailscale filter comes from a debug interface,** the netmap that
  `tailscale debug netmap` prints. Tailscale may change its shape in a release;
  the layer then reports `unknown`. Rules that admit peers by node capability
  are reported as `unknown`. Tailscale SSH taking over port 22 is not modelled.
- **Two things overrule that filter.** A device shared in from another tailnet is
  quarantined: it cannot start a connection, and the layer says `blocked`. This is
  read from the same netmap, so not on Tailscale before 1.98; there an answer of
  `open` says so. When tailscaled
  warns that it rejected the filter over tailnet lock, the layer is `unknown`.
  Both come from Tailscale's source and have been tested with fixtures only.
- **One address family per run:** IPv4 unless `--from` is an IPv6 address.
- **UDP gets no connection attempt.** UDP has no handshake, so the best
  verdict for UDP is `open_unconfirmed`.
- **The real connection comes from the machine you run `check` on.** It says
  nothing about another client. For another peer, run `host --from <its IP>`
  on the host; that evaluates the layers and makes no connection.
- **A failed connection that fits a blocked layer does not prove that layer is
  the cause.** It is consistent with it, and the tool says no more than that.
- **`check` runs your system's `ssh`** with your own configuration, plus
  `BatchMode=yes` and `UpdateHostKeys=no`. What that `ssh` does beyond running
  one command is outside the tool.
- **Client address detection** asks the operating system which source address
  it would use to reach Tailscale's service address and accepts it only inside
  `100.64.0.0/10`. On a network that uses that range for something else, pass
  `--from`.
- **Linux hosts only**, with Docker at its default socket. The client has been
  run on Linux and Windows. The macOS build has not been tested.
- **Tested on one distribution.** The CI host is Ubuntu 24.04, where `iptables`
  is the nftables-backed version. Tailscale's own nftables mode
  (`TS_DEBUG_FIREWALL_MODE=nftables`) has not been tried.
- **The fix for "nothing is listening" is generic.** The tool cannot know
  which service should own a port. It lists stopped containers as a hint.

## Development

```sh
mise install                 # Go, pinned in mise.toml
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...
go test ./...
go test -run Golden -update  # after an intended change to the JSON shape or wording
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/reachcheck-linux-amd64 .
```

CI runs these and then the scripts in [`e2e/`](e2e), which build the real host
and question it. Those rewrite the machine's firewall, Docker and Tailscale
setup, so they refuse to start anywhere but on a GitHub-hosted runner.

Standard library only. `collectHost` in `host.go` is the only code that
inspects the host; the layer logic takes what it read and is pure, which is
what the tests exercise. The client side does two more things: it runs `ssh`
(`sshRemote` in `check.go`) and opens one TCP connection (`dialTCP` in
`dial.go`). One file per layer: `listener.go`, `docker.go`,
`ufw.go`, `tailscale.go`, then `dial.go` and `verdict.go`.

Released under the [MIT License](LICENSE).
