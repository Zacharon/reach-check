# Evidence

What was checked, how, and what came back. Tests with fixtures, runs against a
real host and reviews are different things and are kept in separate sections.

**Sections [6](#6-a-real-host-in-ci) and [7](#7-third-review-before-102) are the current
evidence**: a real host, set up and questioned by CI on every push, and what an
outside review found after that. Sections 1 to 5 record the state on 2026-11-19 and
are kept as they were, with a note where a later section changes them.

| Field | Value |
|---|---|
| Project | `reachcheck` |
| Date | 2026-11-19 |
| Code under test | commit `6805f16` (the repair pass after the second review). Live results in section 2 come from this build and the one before it, `345b7a1` |
| Author | Claude (Anthropic, model Fable 5.2) through Claude Code, under the owner's direction |
| Independent reviewer | Codex (OpenAI, model `gpt-6.2-sol`, reasoning effort high), twice; see section 4 |
| Client | Windows 10, Go 1.27.4 (installed with mise, pinned in `mise.toml`) |
| Host | Linux x86_64 machine, Tailscale 1.104.7, Docker, ufw active, reached with `ssh` and key auth, **no root** |

Commit ids in this file refer to the private development history; this public
repository starts from a fresh export of it. Values in this file are scrubbed.
`100.64.0.1` stands for the host,
`100.64.0.2` for the client, `myhost` for the ssh target. Port numbers other
than 22 are stand-ins, and the services that run on the host are not named.
The raw output stays outside the repository.

## 1. Local test evidence (fixtures)

Run on the Windows client. The inputs are the synthetic files in `testdata/`
and short synthetic strings written inline in the tests. Check mode is tested
with a stand-in for the host and a stand-in for the dial. Nothing here touches
a real machine except `TestDialTCP`, which connects to a listener the test
opens on loopback.

| Check | Command | Result |
|---|---|---|
| Static analysis, client build | `go vet ./...` | pass, no output |
| Static analysis, host build | `GOOS=linux GOARCH=amd64 go vet ./...` | pass, no output |
| Formatting | `gofmt -l .` | pass, no files listed |
| Tests | `go test ./... -count=1` | pass: 71 test functions, 280 passing results including subtests, 0 failed, 0 skipped |

Cases the brief requires, and the test that covers each:

| Required case | Test |
|---|---|
| Loopback-only listener | `TestListenerLayer/loopback_only`, `TestHostReport/unprivileged:_loopback-only_listener` |
| Docker-published port | `TestDockerLayer`, `TestDockerPublishedSaysUfwIsBypassed`, `TestHostReport/Docker-published:...` |
| ufw unknown when unprivileged | `TestUfwLayer/unknown_when_unprivileged`, `TestUfwUnprivilegedHint` |
| ufw allow when readable | `TestUfwLayer/allow:_rule_on_the_Tailscale_interface`, `.../allow:_default_policy` |
| ufw deny when readable | `TestUfwLayer/deny:_explicit_rule,_ufw_sees_the_traffic`, `.../deny:_default_policy,_no_Tailscale_chain`, `TestUfwFixes` |
| Filter accepts | `TestFilterLayer/filter_accepts` |
| Filter rejects | `TestFilterLayer/filter_rejects:_port_absent` and two more, `TestFilterFixPointsAtTheAdminConsole` |
| Layers and the real dial conflict | `TestCheckDisagreement` (both directions, and that no fix is offered), `TestVerdict` (four disagreement rows) |
| An unknown layer never yields "reachable" on its own | `TestUnknownIsNeverCountedAsOpen` (all 4^4 x 6 = 1,536 combinations of layer states and dial outcomes; it tests the verdict logic only), `TestHostUnknownLayerNeverYieldsOpen` (each layer made unreadable in turn), `TestVerdictFailsClosedOnBadInput` |
| JSON shape | `TestGoldenJSON` (three golden files), `TestCheckReportShape` |

**Do the tests bite?** Ten rules were broken on purpose, one at a time, in a
throwaway copy of the source, and the suite run against each copy:

| Deliberate breakage | Failing test results |
|---|---|
| Unknown layers no longer recorded in the verdict | 48 |
| Unreadable ufw reported as `not_applicable` | 21 |
| HTTP error status from tailscaled ignored | 3 |
| Failed dial with open layers reported as `reachable` | 5 |
| Host report not checked against the question asked | 6 |
| A connection from another source address counted | 1 |
| Fix kept on the layer in a disagreement | 1 |
| ufw chains ahead of `ts-input` treated as a verified layout | 8 |
| ssh exit status not checked | 1 |
| Docker wildcard publication ignores the address family | 1 |

Every breakage was caught. An earlier run of the third one, before the review,
was caught by nothing: an error response whose body still parsed went
unnoticed. Three test cases were added then.

**Do the second-review repairs bite?** The second reviewer found that four of
the first repairs had no test that would notice their removal. So for the
second repair pass (commit `6805f16`) each protection was removed in turn from
the committed source, the test named for it was run, and the file was restored
with `git checkout`. A removal counts as caught only when the test fails, not
when the build breaks.

| Protection removed | Caught by |
|---|---|
| A rejected host report does not fall back to `--dial` | `TestRecheckRejectedReportDoesNotFallBackToDial` |
| A connection with no evaluated peer is not counted | `TestRecheckConnectionWithoutAPeerIsNotCounted` |
| No fix on an open or not-applicable layer | `TestRecheckHostReportMustBeConsistent` |
| No fix on an unknown layer | same |
| The host's verdict is worked out again from its layers | same |
| A listed Tailscale address requires a dial target | same |
| Every listed address must be a Tailscale address | same |
| `UpdateHostKeys=no` on the ssh command line | `TestRecheckSSHOptions` |
| An undecided publication stays unknown beside a host socket | `TestRecheckDockerDoesNotGuess` |
| A port entry without container port or protocol is rejected | same |
| Docker is not blamed when the sockets are unread | `TestRecheckDockerIsNotBlamedWhenSocketsAreUnread` |
| ufw claims no bypass for a publication that misses the address | same |
| Local API redirects are not followed | `TestRecheckLocalAPIDoesNotFollowRedirects` |
| The `ss` peer column must be a wildcard | `TestRecheckListenerReadsStateAndPeer` |
| The `ss` state must match the protocol | same |
| A socket on the wrong interface gets an interface fix | `TestRecheckListenerFixNamesTheInterface` |
| A conditional jump to `ts-input` is not a verified layout | `TestRecheckChainLayoutIsReadByWholeWords` |
| A rule with a quoted string is not read | same |
| Interface matches are whole words | same |
| A null or out-of-range protocol entry is rejected | `TestRecheckFilterRejectsANullProtocol` |
| The sudo hint keeps `--iface` | `TestRecheckSudoCommandKeepsTheQuestion` |
| A failed dial is not called proof | `TestRecheckFailedDialIsNotCalledProof` |

22 removed, 22 caught. Not covered this way: ignoring `SIGPIPE`, which needs a
real closed pipe on Linux and has no test. (Since section 6 it has one there.)

## 2. Live evidence (real host): summary only

The tool was also run on 2026-11-19 against one of the owner's own Linux machines
(Docker, ufw without root, Tailscale) from a Windows client on the same tailnet: 24
scripted cases covering every verdict and exit code, then `check --json` on every port
with a listening socket plus a few with none. Every scripted case gave the expected
result. The port check with the first build produced one `disagreement`, a real gap
(tailscaled's own PeerAPI port), which was fixed before release (see the README, "Three
facts the layers rest on"). Run again with the final build, no verdict was contradicted by
its real connection.

This public copy leaves out the per-case table, the sweep's per-port results and the
host's setup, because they describe a real machine. What the live run did and did not
exercise is listed in the README under "What was verified, and how". Nothing on the host
was changed: every command run there was a read.

## 3. Human-usable and agent-native gates

From the Workspace feature standard. Gates 1 to 4 apply to every feature.

| Gate | Result | Evidence |
|---|---|---|
| 1. Shared capabilities | PASS | One command serves both. Text and `--json` are two renderings of the same `Report` value, built by the same functions (`buildCheckReport`, `buildHostReport`, `decide`), and the exit code comes from that value. Live rows 6 and 9 give the same verdict and exit code in both forms, as do rows 1 and 10. |
| 2. Shared state | PASS | The tool keeps no state of its own. Each run reads the system afresh, so there is nothing for a human run and an agent run to disagree about. Live rows 6, 9 and 23: same layer states in text, JSON and host mode. |
| 3. Scoped authority | PASS | The tool acts with the caller's own operating-system rights and nothing more. It never asks for a password (`ssh` runs with `BatchMode=yes`), never runs `sudo`, and reports what it could not read as `unknown` (live: ufw in every unprivileged row). Applying a fix stays with a person: the tool prints fixes and has no code path that applies one. |
| 4. Human usability | PASS | Works with no AI in the loop: `reachcheck help`, plain-language layers, a stated fix, readable usage errors (live rows 19 and 24). |
| 5. Visible supervision | NOT APPLICABLE | The tool writes no user data and causes no external effect. It reads local state and makes one TCP handshake that it closes at once. There is nothing to delegate, approve or cancel. |
| 6. Safe recovery | NOT APPLICABLE | Same reason: no write, so nothing to retry, conflict with or undo. |
| 7. Receipts | NOT APPLICABLE | Same reason: no effect to record. The report itself is the full output. |

## 4. Independent review

| Field | Value |
|---|---|
| Reviewer | Codex (OpenAI), model `gpt-6.2-sol`, reasoning effort high. A different provider from the author, as the owner requires. |
| How | One review task started through T3's `delegate_task`, role "review". The reviewer got the repository path and the nine claims the README and AGENTS.md make, and was asked for a code review against them. It had no other context. |
| Reviewed | The tree that is now commit `c678657`. |
| What it did | Ran `go vet` for both targets and the test suite (all passed), wrote eight synthetic reproductions outside the repository, and read every tracked file and the patch history. It changed nothing in the repository and ran no ssh or network probe. |
| Rounds | Review 1 of the whole tree, then a repair pass (commit `345b7a1`). Review 2 of that repair pass only, then a second repair pass (commit `6805f16`). **The second repair pass has not been reviewed by a second party.** Each of its protections has a test that fails when the protection is removed (section 1). |

The author read the reviewer's full report in its thread, not a summary of it.

Its overall judgement of the reviewed code: the read-only host inspection,
the real-connection requirement for exit 0 and the JSON structure held.
Remote validation, conservative handling of unknowns, accurate naming of the
blocker, fix-free disagreement and parts of the documentation held only in
part.

### Findings and what was done

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | High | `check` accepted a host report for a different port, protocol or peer, and a dial target that was not one of the host's addresses. JSON on stdout was accepted before the ssh error was looked at. | **Fixed.** The report is validated against the question asked, its exit status, and its dial target (`parseHostReport`). A report is accepted only when the remote command exited 1, 2 or 3 (`interpretRemote`). Tests: `TestCheckRejectsWhatTheHostShouldNotSay` (22 cases), `TestInterpretRemote`. |
| 2 | High | A connection from another source address than the evaluated peer still counted, and `--dial` could set a connection to one address against layers that describe another. | **Fixed.** Such a connection is `mismatch` and is not counted. `--dial` is used only when the host could not be asked at all. Tests: `TestCheckDoesNotCountAConnectionFromAnotherAddress`, `TestCheckDialFallback`. |
| 3 | High | The listener and Docker were treated as two gates in a row although they are alternative ways to serve a port, so an unrelated loopback socket, or a loopback-only publication next to a real host service, named the wrong blocker. | **Fixed.** Each of the two layers is evaluated knowing about the other. Test: `TestReviewDockerAndSocketAreAlternativePaths`. |
| 4 | High | The ufw chain-order check judged by the position of one jump. A ufw logging chain ahead of `ts-input`, a drop ahead of the jump, or output that was not an iptables listing could each be read as a verified answer. | **Fixed.** Only two layouts are certified now; everything else is `unknown`. Test: `TestTsAcceptsFirst` (14 cases). |
| 5a | Medium | A Docker publication on `0.0.0.0` counted as open for an IPv6 question. | **Fixed.** Test: `TestReviewDockerRespectsAddressFamily`. |
| 5b | Medium | "Docker-published ports bypass ufw" is more than the Docker API proves. | **Partly declined.** The layer still reports `not_applicable`: the owner's brief states the fact and asks the tool to say it, and all six published ports on the real host connected with ufw active. The output and the README now say it is Docker's default behaviour, was not read from the ruleset, and when it does not hold. |
| 6 | Medium | The `ss` parser ignored the state and peer columns, a socket bound to another interface counted as covering `tailscale0`, and with the Tailscale address unknown an IPv4 wildcard counted for an IPv6 question. | **Fixed.** Tests: `TestReviewListenerReadsEveryColumn`, `TestReviewListenerHonoursInterfaceAndFamily`. |
| 7 | Medium | An unrecognised ufw status became `not_applicable`; `LIMIT` was an unconditional allow; an allow ignores drops in `before.rules`, which the README wrongly said make the layer unknown. | **Fixed, one part declined.** Unrecognised status is an error; port ranges are validated; the README now says `before.rules` is not seen at all. `LIMIT` still counts as allow (declined to make it unknown: it does admit ordinary traffic), and the summary now says it is rate-limited. Test: `TestUfwStatusOddities`. |
| 8 | Medium | Structurally incomplete API responses were read as answers: Docker `null`, a missing `ShieldsUp`, an unknown backend state, an empty filter entry, a missing port bound. The HTTP client followed redirects. | **Fixed.** Tests: `TestReviewDockerRejectsIncompleteAnswers`, `TestReviewFilterRejectsIncompleteAnswers`. The wording for a missing Docker socket no longer claims Docker is down. |
| 9 | Medium | In a disagreement the contradicted layer still printed its fix, and "the real connection attempt agrees" claimed more than a failed connection shows. | **Fixed.** The layer's fix is withheld in text and JSON, and the wording now says a failed connection fits the layer without proving it. Test: `TestCheckDisagreement`. |
| 10 | Medium | The commit author and committer email embed a GitHub username and account number. The evidence keeps some real ports and service names. | **Declined; the owner's decision.** The identity is the GitHub no-reply address the owner's neighbouring repositories already use, chosen for that reason. Whether public history should carry it is for the owner to decide before publishing. Resolved for the public release on 2026-12-01: the real ports and service names were removed (see section 5). |
| 11 | Low | Some printed fixes would change the wrong binding: `0.0.0.0` offered for an IPv6 question, an IPv6 Compose mapping without brackets, a UDP mapping without `/udp`, and the sudo hint dropping `--iface`. | **Fixed.** Tests: `TestReviewComposeMappingMatchesTheQuestion`, `TestReviewListenerHonoursInterfaceAndFamily`. |
| 12 | Low | The documents overstated a few things: `collectHost` as the only code that touches the system, exit 0 always needing a dial (`help` and `version` exit 0), text mode ignoring a failed write, "every input is a fixture file", and a pointer to a review that was still pending. `ssh` could update its known-hosts file. | **Fixed.** Wording corrected here and in the README and AGENTS.md; a failed write now exits 2 in both modes (`TestReviewWriteFailureIsNotAnAnswer`); `ssh` runs with `UpdateHostKeys=no`. |
| S1 | Suspected, medium | Fixture values in the two earlier commits might be real ports. | **Confirmed and fixed.** Some were. The three local commits were rewritten so that no commit on `main` holds them; see section 5. |
| S2 | Suspected, medium | Tailscale and netfilter behaviour assumed without evidence for this version: the empty protocol list, the scope of the PeerAPI exception, and iptables listings that do not show the ruleset ufw uses. | **Addressed in part.** The chain check now requires ufw's own chains in the listing it reads and says `unknown` otherwise. The README states the PeerAPI exception as it is implemented. The empty-protocol rule stays, recorded above as never seen live. (The rule was wrong and is gone: section 6, bug 3.) |

The reviewer also listed tests that did not test what their names promised.
Those are the ones named in the table above. The claim first made here, that
each now asserts the behaviour, was too broad: the second review found four
repairs whose removal no test noticed (the redirect refusal, the failed-dial
wording, `--iface` in the sudo hint, and `UpdateHostKeys=no`). Each has a test
now.

### Second review: the repairs

| Field | Value |
|---|---|
| Reviewer | Codex (OpenAI), model `gpt-6.2-sol`, reasoning effort high, in a new task with no memory of the first review. |
| Started by | The orchestrating session (Claude), after the build thread had finished, because the first repairs had gone unreviewed. |
| Reviewed | `git diff c678657 345b7a1` and the tree at `63cae96`. |
| What it did | Ran `go vet` for both targets and the tests, removed protections to see whether the named tests failed, wrote reproductions outside the repository, and fuzzed the parsers (14,038 executions, no panic). It changed nothing in the repository and ran no ssh or network probe. It did not check the live runs or the privacy scrub. |
| Its judgement | Of the first review's findings: 3 hold, the rest hold in part. Two high-severity defects remained, one of them introduced by the repair. |
| Repaired by | The orchestrating session, in commit `6805f16`. |

| # | Severity | Finding | Disposition |
|---|---|---|---|
| R1 | High | A host report that was rejected still let `--dial` choose the address. A report for another port, with `--dial` and a successful connection, gave `reachable`, exit 0. Introduced by the first repair. | **Fixed.** A rejected report means no connection is attempted. `--dial` is used only when the host could not be reached at all. |
| R2 | High | With the client's Tailscale address not detected and no `--from`, a successful connection from any address counted. | **Fixed.** With no peer the layers were evaluated for, a connection is `mismatch` and not counted. |
| R3 | Medium | An IPv6-wildcard publication for an IPv4 question was called "not in the path" as soon as a host socket covered the address. | **Fixed.** It stays `unknown`. |
| R4 | Medium | Schema 1 promised a fix on every blocked layer; the first repair withheld it in a disagreement and added `mismatch` without changing the version. | **Fixed.** `schema_version` is 2. Nothing was released under 1. |
| R5 | Medium | ufw could be named or dismissed on a chain layout that was not understood: a conditional jump to `ts-input` read as no jump, and comment text read as a chain name or an interface match. | **Fixed.** Rules are read by whole words; a rule with a quoted string, no single target, or a conditional jump makes the layout `unknown`. |
| R6 | Medium | Incomplete API data still gave definite answers: a Docker port entry without its container port or protocol, a filter rule with a null protocol. | **Fixed.** Each is an error, and the layer is `unknown`. |
| R7 | Medium | The host's report was accepted with a blank dial target beside listed addresses, and with a verdict its own layers did not give. | **Fixed.** Both are rejected; the client works the verdict out again. |
| R8 | Medium | With `ss` unreadable, a loopback-only Docker publication was named as the blocker although a host socket might serve the port. | **Fixed.** The Docker layer is `unknown` then. |
| R9 | Medium | The README limited the Docker bypass to a publication on the address asked about, but a loopback-only publication also made ufw `not_applicable` with the bypass wording. | **Fixed in wording, state kept.** ufw stays `not_applicable` there and now says why: nothing serves the port on the Tailscale address, and no ufw change is part of the fix. |
| R10 | Medium | The `ss` parser accepted any peer ending in `:*` and a UDP row in a TCP listing. | **Fixed.** |
| R11 | Low | A socket on the right address but bound to another interface was told to change its address. | **Fixed.** The fix names the interface binding. |
| R12 | Low | A stray fix on an open layer of the host's report could be printed in a disagreement. | **Fixed.** Such a report is rejected. |
| R13 | Low | On Linux a closed stdout pipe could end the process by signal before the failed write was reported. | **Fixed, untested.** `SIGPIPE` is ignored so the write fails and the exit code is 2. No test covers it. |
| R14 | Low | Four first-round repairs had no test that noticed their removal. | **Fixed.** See above. |
| R15 | Documentation | The README overstated the 1,280-case test, left `error` and `mismatch` out of the verdict table, claimed any unparsed ufw rule makes the layer `unknown`, and said every other chain layout is `unknown` although an allow is reported without reading the chains. | **Fixed.** The test now covers six dial outcomes (1,536 cases) and the README says what it does and does not cover. |
| R16 | Not checked | The reviewer could not confirm which port values the history rewrite removed (first review, S1). | **Unchanged.** Section 5 describes what was searched. |

Declined in the first round and left as they were: the Docker bypass is still
reported without reading the ruleset, and a ufw `LIMIT` rule still counts as
allow. The reviewer was asked not to re-argue those unless the code
contradicted the documents; R9 is where it did.

## 5. Privacy check

The public repository was started on 2026-12-01 from a fresh export of `main`, so the
history described below is not part of it. Before release, the names, ports and state of
the services on the host were taken out of this file, the README and DIRECTION.md.

Run on 2026-11-19 against commit `345b7a1` plus this file.

Run again the same day after the second repair pass, by the orchestrating
session: every tracked file, and everything changed since commit `63cae96`,
was searched for the host's Tailscale addresses, tailnet DNS suffix, DNS name,
node ID and node key (read from the host at the time of the search), the
client's Tailscale address, the host's LAN address and the user names. The
changes hold none of them. The port numbers the
sweep printed were not written anywhere in the repository.

- **Tracked files.** Every file from `git ls-files` was searched for the real
  Tailscale IPv4 and IPv6 addresses of the host and of two peers, the host's
  LAN address, its tailnet DNS suffix, the ssh user name, the real container
  and process names, and the port numbers that were replaced by stand-ins.
  One kind of hit remains, and it is deliberate: the JSON field name
  `HaveNodeKey` in a fixture, which holds
  `true` and no key.
- **History of `main`.** `git log -p main` was searched the same way. The
  first two commits originally carried fixtures that reused a few real port
  numbers. They were rewritten with `git filter-branch` before any remote
  existed, the tests pass at each rewritten commit, and the superseded commits
  were dropped from `main`.
- **Not on `main`.** The T3 harness keeps its own checkpoint refs under
  `refs/t3/` in this repository. Their file contents were searched and hold no
  address, name or key, but their ancestry still reaches the pre-rewrite
  commits with the old port numbers. They belong to the harness and were left
  alone. A plain `git push origin main` does not send them; `git push --mirror`
  would.
- **Commit metadata.** Author and committer are the owner's GitHub no-reply
  identity (review finding 10).
- **Outside the repository.** Raw captures and the scrubbing scripts, which
  have to name the real values, are kept in the ignored `raw/` folder and
  never staged.

## 6. A real host in CI

| Field | Value |
|---|---|
| Added | 2026-12-26 |
| Where | The `real-host` job in `.github/workflows/ci.yml`, on every push to `main` and every pull request. Scripts and configuration in `e2e/`. |
| Author | Claude (Anthropic, model Opus 5.6) through Claude Code, under the owner's direction. No second party has reviewed this section's code yet. |
| Host | A GitHub-hosted Ubuntu 24.04 runner, made for the run and destroyed after it. ufw 0.36.2 active (`ufw allow OpenSSH` first), Docker 28.0.4, iptables 1.8.10 (nf_tables), Tailscale 1.106.6 from its `.deb`. |
| Second node | The official Tailscale container, same version, with its own interface, routes and tailnet address. `reachcheck check` and `curl` run in its network namespace. |
| Tailnet | Real WireGuard between two `tailscaled` processes. The control server and relay are headscale 0.29.9 on the same runner, so no Tailscale account or secret is involved. |
| Asked as | `root`; a user in the docker group who is Tailscale's operator; a user with no rights. |

**How a scenario is judged.** The script sets something up, writes down what the
answer has to be, and compares the verdict, the process's exit status, the
blocking layer, the state of all four layers and the connection. `curl` makes the
same connection from the second node at the same time, and has to get the same
result as `reachcheck`. For each kind of block the script then carries out the
fix that `reachcheck` printed, taken from its output, and asks again.

**Result: 46 checks, 0 failed** ([run](https://github.com/Zacharon/reach-check/actions/runs/51975211156) of commit `3db629c`).

`check` was asked from the second node, over ssh as the user named; `host` on the
host itself. `member` and `outsider` are the two users without root. Layers are in
the order listener, docker, ufw, Tailscale filter. "Connection" is what both
`reachcheck` and `curl` got. Rows 31 to 41 ran with Tailscale's netfilter mode off,
so that ufw is in the path, and rows 45 and 46 with Docker's userland proxy off.

| # | What was set up | Asked | Port | Verdict | Layers | Connection |
|---|---|---|---|---|---|---|
| 1 | service up, ufw denies the port: Tailscale lets it in before ufw | check, root | 8080 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 2 | the same port without Tailscale: the ufw rule does work | curl, LAN | 8080 |  |  | timeout |
| 3 | asked on the host: nothing blocks, but nothing connected either | host, root | 8080 | `open_unconfirmed`, exit 2 | open, n/a, n/a, open | none made |
| 4 | without root: ufw stays unknown, the connection settles it | check, member | 8080 | `reachable`, exit 0 | open, n/a, unknown, open | connected |
| 5 | without root and without a connection: not determined | host, member | 8080 | `undetermined`, exit 2 | open, n/a, unknown, open | none made |
| 6 | no rights at all: three layers stay unknown | check, outsider | 8080 | `reachable`, exit 0 | open, unknown, unknown, unknown | connected |
| 7 | no rights and no connection: not determined | host, outsider | 8080 | `undetermined`, exit 2 | open, unknown, unknown, unknown | none made |
| 8 | after those six runs of reachcheck, nothing on the host has changed | - | 8080 | nothing changed |  |  |
| 9 | nothing listens on the port | check, root | 8081 | `blocked`, exit 1, at `listener` | blocked, n/a, n/a, open | refused |
| 10 | after the printed fix: the service is started | check, root | 8081 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 11 | the service listens on loopback only | check, root | 8082 | `blocked`, exit 1, at `listener` | blocked, n/a, n/a, open | refused |
| 12 | after the printed fix: it listens on the Tailscale address | check, root | 8082 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 13 | Docker publishes the port on 127.0.0.1 only | check, root | 8083 | `blocked`, exit 1, at `listener` | blocked, blocked, n/a, open | refused |
| 14 | the ACL has no rule for the port | check, root | 9000 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, n/a, blocked | timeout |
| 15 | the same block, asked on the host without root | host, member | 9000 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, unknown, blocked | none made |
| 16 | the README's transcript is what it really prints | text | 9000 | same text, exit 1 |  |  |
| 17 | after the printed fix: the rule is in the ACL | check, root | 9000 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 18 | the rule is taken out of the ACL again | check, root | 9000 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, n/a, blocked | timeout |
| 19 | Tailscale's shields-up is on | check, root | 8080 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, n/a, blocked | timeout |
| 20 | after the printed fix: shields-up is off | check, root | 8080 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 21 | an IPv6 peer: ip6tables is not read, so ufw is unknown | check, root | 8090 | `reachable`, exit 0 | open, n/a, unknown, open | connected |
| 22 | a UDP port: no connection is attempted | check, root | 8091 | `open_unconfirmed`, exit 2 | open, n/a, n/a, open | none made |
| 23 | tailscaled's own PeerAPI port: no rule in the list, admitted anyway | check, root | 58436 | `reachable`, exit 0 | open, n/a, n/a, unknown | connected |
| 24 | asked about another peer: a connection from this one proves nothing about it | check, root | 8080 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, n/a, blocked | mismatch |
| 25 | the host answers a different question: thrown away, --dial is not used | check, root | 8080 | `undetermined`, exit 2 | unknown, unknown, unknown, unknown | none made |
| 26 | no reachcheck on the host, address given with --dial | check, root | 8080 | `reachable`, exit 0 | unknown, unknown, unknown, unknown | connected |
| 27 | the ssh login is refused | check, nobody | 8080 | `undetermined`, exit 2 | unknown, unknown, unknown, unknown | none made |
| 28 | nobody is left to read the report: exit 2, not a death by signal | host, root | 8080 | exit 2 |  |  |
| 29 | a DROP in Docker's DOCKER-USER chain: Tailscale's forward chain comes first | check, root | 8086 | `reachable`, exit 0 | open, open, n/a, open | connected |
| 30 | a hand-written iptables rule ahead of Tailscale's chain | check, root | 8080 | `undetermined`, exit 2 | open, n/a, unknown, open | timeout |
| 31 | the same DROP in DOCKER-USER, now consulted: outside the four layers | check, root | 8086 | `disagreement`, exit 3 | open, open, n/a, open | timeout |
| 32 | Docker publishes the port: ufw's deny rule is bypassed | check, root | 8086 | `reachable`, exit 0 | open, open, n/a, open | connected |
| 33 | Docker publishes it on 127.0.0.1 only, with ufw in the path | check, root | 8083 | `blocked`, exit 1, at `listener` | blocked, blocked, n/a, open | timeout |
| 34 | after the printed fix: published on the Tailscale address, ufw untouched | check, root | 8083 | `reachable`, exit 0 | open, open, n/a, open | connected |
| 35 | ufw's default policy denies it | check, root | 8084 | `blocked`, exit 1, at `ufw` | open, n/a, blocked, open | timeout |
| 36 | the same block without root: unknown, not guessed | check, member | 8084 | `undetermined`, exit 2 | open, n/a, unknown, open | timeout |
| 37 | after the printed fix: a ufw allow rule on tailscale0 | check, root | 8084 | `reachable`, exit 0 | open, n/a, open, open | connected |
| 38 | an explicit ufw deny rule | check, root | 8085 | `blocked`, exit 1, at `ufw` | open, n/a, blocked, open | timeout |
| 39 | after the printed fix: the allow rule comes first | check, root | 8085 | `reachable`, exit 0 | open, n/a, open, open | connected |
| 40 | ufw allow OpenSSH: the profile's port is read, and only the ACL is in the way | host, root | 22 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, open, blocked | none made |
| 41 | a ufw LIMIT rule counts as allow | check, root | 8092 | `reachable`, exit 0 | open, n/a, open, open | connected |
| 42 | Tailscale is stopped, and ufw denies the port: Tailscale is the blocker, not ufw | host, root | 8080 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, unknown, blocked | none made |
| 43 | after the printed fix: Tailscale is up | check, root | 8080 | `reachable`, exit 0 | open, n/a, n/a, open | connected |
| 44 | tailscaled is not running at all, so its state cannot be read | host, root | 8080 | `undetermined`, exit 2 | open, n/a, unknown, unknown | none made |
| 45 | published on every interface: dockerd holds the socket itself | check, root | 8087 | `reachable`, exit 0 | open, open, n/a, open | connected |
| 46 | published on 127.0.0.1 only | check, root | 8088 | `blocked`, exit 1, at `listener` | blocked, blocked, n/a, open | refused |

The whole job was also run once with Tailscale 1.96.4 on the host, a release
that has to be asked for its filter the old way: 46 checks, 0 failed
([run](https://github.com/Zacharon/reach-check/actions/runs/51974887137)).

### What the real runs found

The first complete run was made against the code as it stood in v1.0.1, before
any repair: 28 scenarios, 5 failed ([run](https://github.com/Zacharon/reach-check/actions/runs/51970350804)). Two of the five
were bug 2. The other three were wrong expectations on the part of the script's
author, and corrected the documents instead of the code.

| # | Bug | What it did | Test that fails without the repair |
|---|---|---|---|
| 1 | The packet filter was read from tailscaled's `debug-packet-filter-matches`. Since Tailscale 1.100 a changed ACL updates the filter that is enforced and not what that endpoint returns. | After an ACL change the tool could answer from the old filter: "blocked" for a port the fix it had advised had just opened, and "open" for one whose access had been taken away. | `TestRealHostFilterIsTheOneBeingEnforced` |
| 2 | `ufw status verbose` prints a rule made from an application profile as `22/tcp (OpenSSH)`. The parser knew only the bare name, which that command never prints. | On any host set up with `ufw allow OpenSSH`, a port that ufw really blocked came out as `undetermined`. | `TestRealHostUfwApplicationProfile` |
| 3 | A packet-filter entry with an empty protocol list was read as "TCP and UDP". Tailscale's source says such an entry matches nothing, and on the real host a policy rule that named no protocol arrived with its protocols written out. | Could have called a closed port open. Never seen to happen. | `TestRealHostEmptyProtocolListMatchesNothing` |
| 4 | Tailscale takes its firewall chains away when it stops. The tool took their absence to mean that ufw sees tailnet traffic. | On a host where Tailscale was stopped, the verdict was "blocked at ufw", with a ufw rule as the fix ([run](https://github.com/Zacharon/reach-check/actions/runs/51971724361)). | `TestRealHostUfwIsNotBlamedWhileTailscaleIsStopped` |
| 5 | The fix for an ACL block named Tailscale's admin console whatever control server the node belongs to. | On a tailnet run by headscale it sent the reader to a policy that does not govern the host. | `TestRealHostFixNamesTheControlServer` |
| 6 | `check` looked for `reachcheck` on the host in one folder of the ssh user's home only. | Installed on the PATH, as the README now says, it was not found. | `TestRealHostCheckFindsReachcheckOnThePath` |

Bugs 1, 2, 4 and 5 showed up in a run. Bug 3 came from reading Tailscale's
source against the filter the host printed, and bug 6 from writing the install
line.

**Bug 1 on the real host.** It first looked like a flaky job: after an ACL
change the script waited for the new filter, and in some runs that never came.
headscale's log showed that it had the new policy, and Tailscale's source showed
why the endpoint did not. The two ways of reading the filter were then run
side by side, asking right after `curl` had seen the change take effect
([run](https://github.com/Zacharon/reach-check/actions/runs/51974180501)):

| Filter read from | Runs | Result |
|---|---|---|
| `debug-packet-filter-matches`, as in v1.0.1 | 3 | Wrong in all 3, exit 3: twice "blocked" with access just given and the connection succeeding, once "open" with access just taken away and the connection failing |
| the live netmap | 4 | Right in all 4, both ways. In one of them the old endpoint still lacked the rule while the port already answered |

What the real host corrected in the documents:

- A DROP in Docker's `DOCKER-USER` chain did not stop tailnet traffic there in
  Tailscale's default mode, because Tailscale's forward chain came first. The
  README said such a rule ends in `disagreement`. It does with the mode off.
- With Docker's userland proxy off, a published port still has a listening
  socket: `dockerd` holds it. The README called that case "no host socket".
- `ts-input` accepts `tailscale0` before its CGNAT rules, not after them as the
  fixture had it. The tool reads both orders.

### One failure without an explanation

During development one job stopped before it had asked anything, because
headscale did not answer within 30 seconds of being started ([run](https://github.com/Zacharon/reach-check/actions/runs/51972215869)).
The cause was not found. More than 400 restarts at different moments of its first
start did not bring it back, and none of the more than 40 setups since has failed
that way. The setup now keeps headscale from starting before it is configured,
and prints the services' logs when anything fails.

### Do the new tests bite?

Each repair was taken out in turn in CI, and the test named for it was run. It
counts as caught only when the code still builds and that test fails. The job
that did this was run and not kept ([run](https://github.com/Zacharon/reach-check/actions/runs/51972215869), and
[run](https://github.com/Zacharon/reach-check/actions/runs/51974410164) for the first row).

| Repair removed | Caught by |
|---|---|
| The filter is read from the live netmap | `TestRealHostFilterIsTheOneBeingEnforced` |
| ufw's application-profile rules are read | `TestRealHostUfwApplicationProfile` |
| The fix names the node's control server | `TestRealHostFixNamesTheControlServer` |
| An empty protocol list matches nothing | `TestRealHostEmptyProtocolListMatchesNothing` |
| `check` looks on the PATH | `TestRealHostCheckFindsReachcheckOnThePath` |
| ufw is not blamed while Tailscale is stopped | `TestRealHostUfwIsNotBlamedWhileTailscaleIsStopped` |
| A chain order that was not checked is not stated as a fact | same |

7 removed, 7 caught. With nothing removed: 76 test functions, 293 passing
results including subtests, 0 failed, 0 skipped.

### Still not shown on a real host

- **Tailscale's own control plane.** CI uses headscale. The node software is the
  same, and the filter arrives in the same form, but the policy was written and
  delivered by headscale. The runs on 2026-11-19 (section 2) were on Tailscale's.
- **Rules that admit peers by node capability.** headscale 0.29.9 sends none.
- **A disagreement where a layer says blocked and the connection succeeds.** Seen
  once, on 2026-11-19.
- **ufw's default policy set to allow, and rules with a source or destination
  address, a port range or a port list.** Fixtures only.
- **A conditional jump to Tailscale's chain, and a host report that contradicts
  itself.** Fixtures only; neither happens without someone making it happen.
- **A connection when no peer is named,** which is not counted. Fixtures only: on
  the CI host the client's address is always detected.
- **Any distribution but Ubuntu 24.04, `iptables-legacy`, and Tailscale's
  nftables mode.**
- **Another machine as the client.** The second node is a container on the same
  runner. Its packets do go through WireGuard and the host's firewall, but never
  over a physical network.
- **The macOS build.**

## 7. Third review, before 1.0.2

| Field | Value |
|---|---|
| Reviewer | Codex (OpenAI), model `gpt-6.3-astra`, reasoning effort high. A different provider from the author. It was asked to break the release and was not told what the author thought of it. |
| When | 2026-12-26, in three rounds: the whole change (commit `ef51c50`), the repairs (`49e0042`), and the second repairs (`e51f74b`). |
| What it did | Read the code, Tailscale's, ufw's and Docker's own sources, and the CI logs. It ran nothing and changed nothing. |
| Its judgement | Hold, three times. The third was over one gap in the repair of T3, and it raised two smaller points. All three were answered in commit `8cb9a71`. **No second party has read that commit**: the reviewer could not be started again that day. |
| Repaired by | Claude (Anthropic), who wrote the change. |

| # | Finding | What it did | Repair |
|---|---|---|---|
| T1 | The suggested ACL rule named no protocol. | Asked about TCP, it let in UDP on that port as well. | The rule names the protocol. |
| T2 | The suggested ufw rule named no source. | It let in every device the ACL lets in. | It names the peer asked about and this host's Tailscale address, and says how to widen it. |
| T3 | A report with the wrong exit status, behind a login banner, cut short, or from an ssh that died was taken for "could not be asked". | With `--dial`, a port the host had just called blocked could come out as `reachable`, exit 0, from another machine's answer. | Any output that holds a report is an answer, and one that cannot be used is thrown away without a connection. |
| T4 | A ufw rule on `tailscale+` was compared letter by letter. | A deny was passed over. | A trailing `+` is a prefix, as in iptables. |
| T5 | A ufw rule with a bare IPv6 address was read as an IPv4 rule. | A deny for an IPv6 peer was passed over. | The family is read from the addresses too. |
| T6 | A port published by Docker was said to bypass ufw for IPv6 as well. | Docker's proxy on the host usually answers IPv6, and ufw does see that. | For an IPv6 peer ufw's own rules are judged, and `unknown` is the answer when they do not allow the port. |
| T7 | Quarantined peers, and a filter that tailnet lock rejects, were not considered. | `open` for a peer that cannot start a connection. | Quarantined peers are `blocked`; a rejected filter, and "every peer" when some are quarantined, are `unknown`. |
| T8 | A filter entry without a protocol list was read as "matches nothing". | A changed format could have become "blocked". | The layer is `unknown`. |
| T9 | A ufw profile called "Office ALLOW List" hid the action of its rule. | A deny was passed over. | Names are taken out before the action is looked for, and a line with two possible actions is not guessed at. |
| T10 | A failed attempt from another address was held against the peer asked about. | `disagreement` without grounds. | It is `error`, and not counted. |
| T11 | An older reachcheck on the host kept answering. | Its known mistakes stayed in the answers after the client was updated. | The host has to run the same version. |
| T12 | The release workflow could write everywhere, and did more than its comment said. | Nothing yet; it had not been used. | Only the job that makes the draft can write. |

Each has a test in `review3_test.go`, except T12. Those that a real host can show are
checks in CI as well. There are now 55, all passing
([run](https://github.com/Zacharon/reach-check/actions/runs/52026402660) of commit `8cb9a71`).
Section 6 lists the first 46. These are the nine that came after:

| What was set up | Asked | Port | Verdict | Layers | Connection |
|---|---|---|---|---|---|
| the printed ACL rule lets in TCP only: UDP on the same port stays blocked | host, root | 9000 | `blocked`, exit 1, at `listener` | blocked, n/a, n/a, blocked | none made |
| asked about another peer, and this one's attempt fails | check, root | 9000 | `blocked`, exit 1, at `tailscale_filter` | open, n/a, n/a, blocked | error, not counted |
| the host reports a block, behind a banner and with exit 0, and `--dial` is given | check, root | 9000 | `undetermined`, exit 2 | unknown, unknown, unknown, unknown | none made |
| the report says it is from an older reachcheck, and `--dial` is given | check, root | 8080 | `undetermined`, exit 2 | unknown, unknown, unknown, unknown | none made |
| Docker publishes the port, ufw denies it, and the peer uses IPv6 | check, root | 8086 | `undetermined`, exit 2 | open, open, unknown, open | timeout |
| the printed ufw rule is for one peer: another stays blocked | host, root | 8084 | `blocked`, exit 1, at `ufw` | open, n/a, blocked, blocked | none made |
| a ufw deny rule on `tailscale+`, with an allow after it | check, root | 8093 | `blocked`, exit 1, at `ufw` | open, n/a, blocked, open | timeout |
| a ufw deny rule for a profile called "Office ALLOW List", with an allow after it | check, root | 8094 | `blocked`, exit 1, at `ufw` | open, n/a, blocked, open | timeout |
| a ufw deny rule for one IPv6 address, which ufw lists without "(v6)", with an allow after it | check, root | 8090 | `undetermined`, exit 2 | open, n/a, unknown, open | timeout |

The same checks were run once against the code as it was before these repairs
([run](https://github.com/Zacharon/reach-check/actions/runs/52025440500)): eight of the
nine fail there. The ninth, that the printed ufw rule is for one peer, says nothing about
the old code, because the script looks for the rule in its new wording. In four of the
eight the tool had said that nothing on the host was in the way, and the connection failed.

Not shown on a real host: a quarantined peer and a filter rejected by tailnet lock.
headscale has neither, so both rest on Tailscale's source and fixtures.
