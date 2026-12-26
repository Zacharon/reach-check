# reachcheck: working agreements

`CLAUDE.md` imports this file (`@AGENTS.md`). Edit only `AGENTS.md`.

Read [DIRECTION.md](DIRECTION.md) for the owner's goal and
[README.md](README.md) for what the tool does.

## Standing rules

1. **The tool is strictly read-only.** It never changes a firewall rule, an
   ACL, a container or a service, on any machine. It reads, makes one TCP
   handshake that it closes at once, and prints. A fix is text for a person to
   act on. Do not add a flag that applies one.
2. **Unknown is a result.** A layer that cannot be read or evaluated is
   `unknown`, with the reason and how to get an answer. Never guess. Never let
   an unknown layer, an error, an unparsed line or an unrecognised value count
   as open. Exit code 0 requires a real successful connection.
3. **Never claim a check ran when it did not.** That holds for the tool's
   output (`not_run` is a state) and for every document here. Keep "tested
   with fixtures" and "verified live" apart, and label each.
4. **Privacy.** This repository may become public. Nothing private goes in:
   no real Tailscale IPs, LAN IPs, hostnames, node keys, node IDs, usernames,
   or raw captured output from a real machine. Fixtures are synthetic and use
   documentation addresses (`100.64.0.x`, `192.0.2.x`, `fd7a:115c:a1e0::x`).
   Raw captures stay outside the repository or in the ignored `raw/` folder.
   Before finishing any change, search the tracked tree for the real values.
   One exception: output of the `real-host` job in CI. That machine exists for
   one run, and its tailnet addresses come from a control server inside the job.
5. **No push or release without the owner.** Commit locally.
   Creating a remote, pushing, tagging a release or making the repository
   public are the owner's decisions.
6. **Say who wrote it.** The code is AI-written under the owner's direction.
   The README says so. Never imply the owner hand-wrote it.
7. **`DIRECTION.md` belongs to the owner.** Its `## Corrections` section
   records the owner's real corrections only. Never invent an entry.

## Working on the real host

- Run only read-only commands there. Change no service, container, rule or
  setting. Leave nothing behind except the binary in its own folder
  (`~/reachcheck/`).
- Do not use `sudo`, do not ask for a password and do not work around its
  absence. Without root the ufw layer is unknown, and the tool says so.
- `e2e/` is the opposite: it rewrites the firewall, Docker and Tailscale setup of
  the machine it runs on. It is for GitHub-hosted runners only and refuses to
  start anywhere else. Leave that check in place.

## Engineering notes

- Go, standard library only. Add a dependency only where it clearly earns
  its place, and say why in the commit.
- The Go version is pinned in `mise.toml`. `mise install` provides it.
- Before every commit: `go vet ./...` and `go test ./...`, plus
  `GOOS=linux GOARCH=amd64 go vet ./...` because the host build is Linux.
- `e2e/scenarios.sh` checks the tool against a real host in CI. Write an expected
  answer there from what the script set up, not from what the tool prints. It
  also compares the README's transcript with the real output, so a change of
  wording means updating both.
- `collectHost` in `host.go` is the only code that inspects the host. On the
  client, `sshRemote` runs ssh and `dialTCP` opens one connection. Keep the
  layer logic pure so fixtures can test it.
- A connection only counts as evidence when it follows the path the layers
  describe: to the host's own Tailscale address, from the peer the layers were
  evaluated for. Keep it that way.
- The `--json` shape is a contract documented in the README and pinned by
  `testdata/golden_*.json`. Removing, renaming or redefining a field means
  bumping `SchemaVersion`.
- Build for the host with
  `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/reachcheck-linux-amd64 .`
