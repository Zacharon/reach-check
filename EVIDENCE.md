# Evidence

What was checked, how, and what came back. Local test evidence and live
evidence are different things and are kept in separate sections.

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
repository starts from a fresh export of it. Values in this file are scrubbed. `100.64.0.1` stands for the host,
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
real closed pipe on Linux and has no test.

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
| S2 | Suspected, medium | Tailscale and netfilter behaviour assumed without evidence for this version: the empty protocol list, the scope of the PeerAPI exception, and iptables listings that do not show the ruleset ufw uses. | **Addressed in part.** The chain check now requires ufw's own chains in the listing it reads and says `unknown` otherwise. The README states the PeerAPI exception as it is implemented. The empty-protocol rule stays, recorded above as never seen live. |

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
