# reachcheck

`reachcheck` answers one question: "I cannot reach port N on this host. Which
layer is stopping it, and what exactly do I change?"

On a Linux machine that runs Docker, ufw and Tailscale, four separate layers
can stop a port, and none of them tells you it was the one. `reachcheck`
inspects each layer, makes one real connection from the client, and names the
first layer that blocks, with the command or the admin-console page that fixes
it.

The tool is read-only. It changes no firewall rule, ACL, container or service.

## Install

Download a binary from the [releases page](https://github.com/Zacharon/reach-check/releases):
Linux amd64 and arm64, macOS arm64, and Windows amd64. Each release has a `SHA256SUMS` file;
check your download against it, for example with
`sha256sum --check --ignore-missing SHA256SUMS`. Rename the file to `reachcheck` (or
`reachcheck.exe`) to match the commands below.

Or build it with Go 1.27.4 or newer:

```sh
go install github.com/Zacharon/reach-check@latest
```

This works from v1.0.1 on. v1.0.0 declared a module path that `go install` cannot fetch. Go
names the installed binary after the repository, so it arrives as `reach-check`; rename it to
`reachcheck` if you want the commands below to match. You need the binary on two machines;
[Run it](#run-it) covers the host copy.

## What the output looks like

This is `reachcheck host 9000` rendered from the synthetic test fixtures in `testdata/`, not from
a real machine, with the detail lines under each layer cut for length. A full run against a real
host, addresses replaced, is under [Example](#example).

```text
reachcheck: TCP port 9000 on this host (100.64.0.1), asked for peer 100.64.0.2

  1. Listener           OPEN     A service is listening on TCP port 9000 at an address that covers this host's Tailscale address 100.64.0.1.
  2. Docker publishing  N/A      No running container publishes TCP port 9000.
  3. ufw                UNKNOWN  ufw's rules could not be read.
  4. Tailscale filter   BLOCKED  The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
  5. Real connection    NOT RUN  No connection was attempted: that has to come from the client. From the client, run: reachcheck check <ssh-target> 9000

VERDICT: BLOCKED
  Blocked at the Tailscale packet filter (ACL). The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
  Fix: Tailscale admin console, Access controls (https://login.tailscale.com/admin/acls/file). Add a rule that lets the client reach this host on tcp port 9000, ...
  (exit code 1)
```

## Who wrote this

An AI model (Claude, from Anthropic) wrote the code, the tests and this README
under the owner's direction. The owner set the goal and the rules in
[DIRECTION.md](DIRECTION.md) and [AGENTS.md](AGENTS.md) and did not hand-write
the code. A second AI model from a different provider (Codex, from OpenAI)
reviewed it twice: once in full, and once to check the repairs made after the
first review. The second review found more, including two ways the tool could
still say `reachable` without proof. Those were repaired too. Each of those
last repairs has a test that fails when the repair is removed, but no second
party has read them. The findings of both reviews and what was done about each
are in [EVIDENCE.md](EVIDENCE.md).

## What it checks

| # | Layer | Question | Source | Needs root |
|---|---|---|---|---|
| 1 | Listener | Is anything listening on the port, and on which address? | `ss -H -l -n -p` | no |
| 2 | Docker publishing | Does a container publish the port, and to which host address? | Docker Engine API on `/var/run/docker.sock` | no (docker group) |
| 3 | ufw | Does ufw allow the port in on the Tailscale interface, and does ufw see that traffic at all? | `ufw status verbose`, `iptables -S INPUT`, `iptables -S ts-input` | **yes** |
| 4 | Tailscale filter (ACL) | Does this node's packet filter accept the port from the client? | tailscaled LocalAPI on its Unix socket | no (root or the Tailscale operator user) |
| 5 | Real connection | Does a TCP connection from the client succeed? | one TCP handshake, closed at once | no |

Each layer answers `open`, `blocked`, `not_applicable` or `unknown`.

## Run it

You need the binary on both machines: the client you are sitting at, and the
host whose port you cannot reach. The client drives the host over `ssh`, so
`ssh <host>` has to work without a password prompt.

```sh
# Build (Go 1.27; `mise install` provides the pinned version)
go build -trimpath -o dist/reachcheck .                 # for the client (reachcheck.exe on Windows)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/reachcheck-linux-amd64 .

# Put the Linux build on the host, in its own folder
ssh myhost 'mkdir -p ~/reachcheck'
scp dist/reachcheck-linux-amd64 myhost:reachcheck/reachcheck
ssh myhost 'chmod 755 ~/reachcheck/reachcheck'

# From the client: inspect the host's layers, then really connect
reachcheck check myhost 8080
reachcheck check myhost 8080 --json
```

`check` finds your client's own Tailscale address and asks the host about that
peer. Pass `--from <ip>` if detection fails. It then connects to the host's
own Tailscale address, as the host reported it. A connection only counts if it
leaves your machine from that same client address; one that took another
route (over the LAN, say) is shown as `mismatch` and not counted. If the
client's address is not detected and you give no `--from`, no connection is
counted at all, because the layers were not evaluated for any one peer.

`--dial <ip>` is for one case only: the host could not be reached over `ssh`,
or has no `reachcheck` on it. The tool then connects to the address you gave
and says the host did not confirm it. All four layers stay `unknown`, and
`reachable` means only that this address answered on this port. `--dial` is
not used when the host did answer, including when its answer was rejected.

ufw needs root. Without it, layer 3 reports `unknown` and prints the command
that answers it. Run that command on the host yourself:

```sh
sudo ~/reachcheck/reachcheck host 8080 --from <client Tailscale IP>
```

`host` mode inspects the machine it runs on and makes no connection. `reachcheck
help` lists every flag.

## Example

Output from a real run, with every address, name and port number replaced. The client asks about a port that a service listens on, on all
interfaces, but that the Tailscale ACL does not include:

```text
$ reachcheck check myhost 9000
reachcheck: TCP port 9000 on myhost (100.64.0.1), asked for peer 100.64.0.2

  1. Listener           OPEN     A service is listening on TCP port 9000 at an address that covers this host's Tailscale address 100.64.0.1.
       - Listening on 0.0.0.0:9000 (all IPv4 interfaces), process exampled
  2. Docker publishing  N/A      No running container publishes TCP port 9000.
       - Containers using host networking, whose ports are ordinary host listeners and not Docker-published ports: status-page
  3. ufw                UNKNOWN  ufw's rules could not be read.
       Why unknown: `ufw status` failed: ERROR: You need to be root to run this script
       To find out: Run the inspection as root on the host: sudo /home/user/reachcheck/reachcheck host 9000 --proto tcp --from 100.64.0.2
       - Hint, not a result: Tailscale's netfilter mode is on. In that mode tailscaled normally installs a rule that accepts everything arriving on tailscale0 before ufw's chains run, which would make ufw irrelevant to Tailscale traffic. Confirming it means reading the live ruleset, which needs root.
  4. Tailscale filter   BLOCKED  The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
       Fix: Tailscale admin console, Access controls (https://login.tailscale.com/admin/acls/file). Add a rule that lets the client reach this host on tcp port 9000, for example {"action": "accept", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]} (use the tag, user or host alias your policy normally uses in place of the addresses). Save it; the node gets the new filter within seconds. Then run this again.
       - No peer at all is allowed to reach TCP port 9000 on this node.
  5. Real connection    TIMEOUT  Connection to 100.64.0.1:9000 got no answer within 5s.

VERDICT: BLOCKED
  Blocked at the Tailscale packet filter (ACL). The packet filter has no rule accepting TCP port 9000 from 100.64.0.2. Tailscale drops the connection before it reaches the host's network stack.
  Fix: Tailscale admin console, Access controls (https://login.tailscale.com/admin/acls/file). Add a rule that lets the client reach this host on tcp port 9000, for example {"action": "accept", "src": ["100.64.0.2"], "dst": ["100.64.0.1:9000"]} (use the tag, user or host alias your policy normally uses in place of the addresses). Save it; the node gets the new filter within seconds. Then run this again.
  - The real connection attempt failed too, which fits: Connection to 100.64.0.1:9000 got no answer within 5s. That does not by itself prove this layer is the cause.
  - No answer for: ufw. It may be blocking as well.
  (exit code 1)
```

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
    "root": false                // whether the host inspection ran as root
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
    "local_addr": "100.64.0.2", // source address used, when connected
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
attempt failed for a reason that says nothing about the port (no route, for
example). `mismatch` means a connection succeeded but cannot be tied to the
path the layers describe: it left the client from an address other than
`from`, or `from` is empty. The verdict treats `error` and `mismatch` like
`not_run`.

In `check` mode the client validates the host's report before using it: same
schema version; same port, protocol and peer as were asked; four layers in
order with known states; a `fix` on blocked layers and on no others; an exit
status that matches the report; a verdict that is the one those layers give
(the client works it out again); and a `dial_target` that is one of the host's
own Tailscale addresses. A report that fails any of these is discarded, all
four layers become `unknown`, and no connection is attempted.

Three files under `testdata/` (`golden_*.json`) pin this shape byte for byte.

## Three facts the layers rest on

**Docker-published ports bypass ufw.** Docker's NAT rules carry the traffic
through the FORWARD chain, and ufw's port rules sit on INPUT. When a container
publishes the port on the address in question, layer 3 reports
`not_applicable` and says so. This is Docker's default behaviour. The tool
does not read it from the ruleset, and it does not hold on a host where Docker
runs with its iptables management turned off.

When a container publishes the port somewhere else only (on loopback, say) and
nothing else serves it, the Docker layer is `blocked`. Layer 3 is still
`not_applicable`, but for a different reason, which it states: nothing serves
the port on the Tailscale address for ufw to decide about, and once the
mapping is fixed Docker's NAT carries the traffic past ufw. If the host's
sockets could not be read, the tool cannot tell whether something else serves
the port, and the Docker layer is `unknown` instead of `blocked`.

**Tailscale usually takes its traffic before ufw sees it.** With Tailscale's
netfilter mode on (the default), tailscaled inserts a jump to its own
`ts-input` chain at the top of INPUT, and that chain accepts everything
arriving on `tailscale0`. ufw's chains come after. A `ufw deny` then has no
effect on Tailscale traffic, and "open the port in ufw" fixes nothing. This
comes from [Tailscale's source](https://github.com/tailscale/tailscale/blob/main/util/linuxfw/iptables_runner.go).
The tool does not assume it. When ufw's own rules allow the port, layer 3 is
`open` and the chains are not consulted. When they do not, the tool reads the
live chains as root with `iptables -S` and answers only the two layouts it can
be sure of. If the first rule of INPUT is a plain jump to `ts-input`, ufw's
chains follow, and `ts-input` accepts `tailscale0`, ufw is `not_applicable`.
If INPUT holds ufw's chains and no jump to `ts-input`, ufw's own answer
stands, and a deny is `blocked`. Any other layout is `unknown`: a jump that is
not first, a jump with a condition on it, a rule carrying a quoted comment, or
a rule in `ts-input` the tool does not recognise. It does not work out what
such rules do to a packet. Without root it says `unknown` and mentions the
netfilter mode as a hint.

**tailscaled's own PeerAPI port is not governed by the filter list.** A sweep
of every listening port on the real host found one port where the filter list
had no rule and a connection succeeded anyway. The port was tailscaled's own
peer-to-peer service, which Tailscale admits through a hook inside tailscaled.
The tool reported a `disagreement` at the time. Where the list has no rule
for that port, the filter layer now answers `unknown` instead of `blocked`.

## What was verified, and how

"Live" means run against a real Linux host (Tailscale 1.104.7, Docker, ufw
active) from a Windows client on the same tailnet on 2026-11-19. "Fixtures"
means `go test` with the synthetic files in `testdata/`. They are different
kinds of evidence; [EVIDENCE.md](EVIDENCE.md) has the expected and observed
result for each case.

| Behaviour | Live | Fixtures |
|---|---|---|
| Listener: all interfaces, Tailscale address, loopback only, nothing listening | yes | yes |
| Docker: published on the Tailscale address, published on loopback only, not published | yes | yes |
| Docker: published with the userland proxy off (no host socket) | **no** | yes |
| ufw: `unknown` without root, with the reason and the sudo command | yes | yes |
| ufw: allow, deny, default policy, bypass by Tailscale's chain (all need root) | **no** | yes |
| Tailscale filter: accepts, rejects | yes | yes |
| Tailscale filter: unreadable (non-operator user, HTTP 403), shields-up, capability rules | **no** | yes |
| Real connection: connected, refused, timeout | yes | yes |
| Verdict `reachable`, `blocked`, `undetermined`, `open_unconfirmed` | yes | yes |
| Verdict `disagreement` | once, see above | yes |
| IPv6 peer | one case | yes |
| UDP (layers only; no connection is attempted) | one case | yes |
| Host unreachable over ssh, binary missing on the host | yes | yes |
| A host report that answers a different question, or is inconsistent with itself, is rejected | **no** | yes |
| A rejected host report does not fall back to `--dial` | **no** | yes |
| A connection from another source address, or with no peer named, is not counted (`mismatch`) | **no** | yes |
| ufw chain layouts with a conditional jump or a quoted comment are `unknown` | **no** | yes |

The whole ufw-with-root path has **never run on a real machine**. The author
had no root on the host, and did not ask for it. Its parsers follow the
documented output of `ufw status verbose` and `iptables -S`, and the tests
feed them hand-written fixtures.

## Limits

- **ufw needs root.** Unprivileged, layer 3 is `unknown`.
- **Only ufw is read.** firewalld, hand-written nftables or iptables rules and
  Docker's `DOCKER-USER` chain are not inspected. If one of them blocks, the
  layers say open, the connection fails, and the verdict is `disagreement`.
- **ufw rules the tool cannot evaluate make layer 3 `unknown` when they could
  change the answer:** application profiles (`OpenSSH`) and source ports. Such
  a rule is passed over only when its action is known and agrees with the
  outcome anyway, so that matching or not makes no difference. For an IPv6
  peer the tool does not read `ip6tables`, so a ufw deny is `unknown` there
  too.
- **`--dial` connects to an address the host did not confirm.** It is used
  only when the host could not be asked, and the report says so.
- **Rules in ufw's `before.rules` are not seen at all.** They do not appear in
  `ufw status`. A custom drop there can block a port that layer 3 calls `open`.
- **A ufw `LIMIT` rule counts as allow.** The summary says it is rate-limited.
- **The Docker bypass is assumed from Docker's defaults,** as described above.
- **The Tailscale filter comes from a debug endpoint**
  (`debug-packet-filter-matches`). Tailscale may change its shape in a
  release; the layer then reports `unknown`. Rules that admit peers by node
  capability are reported as `unknown`. Tailscale SSH taking over port 22 is
  not modelled.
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
  run on Windows only.
- **The fix for "nothing is listening" is generic.** The tool cannot know
  which service should own a port. It lists stopped containers as a hint.

## Development

```sh
mise install                 # Go, pinned in mise.toml
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...
go test ./...
go test -run Golden -update  # after an intended change to the JSON shape or wording
```

Standard library only. `collectHost` in `host.go` is the only code that
inspects the host; the layer logic takes what it read and is pure, which is
what the tests exercise. The client side does two more things: it runs `ssh`
(`sshRemote` in `check.go`) and opens one TCP connection (`dialTCP` in
`dial.go`). One file per layer: `listener.go`, `docker.go`,
`ufw.go`, `tailscale.go`, then `dial.go` and `verdict.go`.

Released under the [MIT License](LICENSE).
