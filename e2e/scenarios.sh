#!/usr/bin/env bash
# Run reachcheck against the host that setup.sh built, and compare every answer
# with what was really set up. Nothing here is simulated: the listeners, the
# firewall rules, the ACL and the connections are real.
#
# Each row checks the verdict, the exit code, the blocking layer, the state of
# all four layers and the connection. The connection is made twice, once by
# reachcheck and once by curl, and the two have to agree. A connection that gets
# no answer is given up after 3 seconds: every hop is on this machine.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. ./lib.sh

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
rows=0 failed=0
report="" # the last report, as JSON
tmp=$(mktemp -d)
on_laptop true # finds the laptop's container once, for every later call

record() { # HOW PORT TITLE WANT GOT
  local mark=pass
  rows=$((rows + 1))
  if [ "$4" != "$5" ]; then
    mark=FAIL
    failed=$((failed + 1))
  fi
  printf '%s  %-14s %-5s %s\n      got   %s\n' "$mark" "$1" "$2" "$3" "$5"
  if [ "$mark" = FAIL ]; then
    printf '      want  %s\n%s\n' "$4" "$report"
  fi
  printf '| %s | %s | %s | %s | %s |\n' "$mark" "$3" "$1" "$2" "${5//|/·}" >>"$summary"
}

# The facts a row is judged on, from the report and the process's exit status:
# "VERDICT EXIT BLOCKER | LISTENER DOCKER UFW FILTER | CONNECTION"
facts() { # EXIT_STATUS
  jq -r --argjson status "$1" '
    [ .verdict.result,
      (.verdict.exit_code | if . == $status then . else "\(.)-but-exited-\($status)" end),
      (.verdict.blocking_layer | if . == "" then "-" else . end),
      "|", (.layers[].state | if . == "not_applicable" then "n/a" else . end),
      "|", .dial.state,
      (if .verdict.unknown_layers == [.layers[] | select(.state == "unknown") | .name] then empty else "unknown_layers-wrong" end)
    ] | join(" ")' <<<"$report" || echo "no usable report"
}

# A second opinion that shares no code with reachcheck.
connect() { # HOST:PORT
  local status=0
  on_laptop curl --silent --output /dev/null --connect-timeout 3 --max-time 6 "http://$1/" || status=$?
  case $status in
    0) echo connected ;;
    7) echo refused ;;
    28) echo timeout ;;
    *) echo "curl-exit-$status" ;;
  esac
}
gets() { [ "$(connect "$1")" = "$2" ]; } # HOST:PORT CONNECTION

# Ask from the laptop: reachcheck inspects the host over ssh, then connects.
check() { # USER PORT TITLE "VERDICT EXIT BLOCKER" "LISTENER DOCKER UFW FILTER" CONNECTION [FLAG...]
  local user=$1 port=$2 title=$3 want="$4 | $5 | $6" target="$HOST_IP:$2" status=0 got dialed second
  shift 6
  case "$*" in *"$LAPTOP_IP6"*) target="[$HOST_IP6]:$port" ;; esac
  # After a change on the host the two nodes can need a few seconds to find each
  # other again. So where a connection is expected, curl has to get through first.
  # reachcheck is then asked once.
  [ "$want" = "${want%| connected}" ] || wait_for 30 "curl to connect to $target" gets "$target" connected
  connect "$target" >"$tmp/second" &
  report=$(on_laptop reachcheck check "$user@myhost" "$port" --timeout 3s --json "$@") || status=$?
  wait $!
  got=$(facts "$status")
  dialed=$(jq -r .dial.state <<<"$report" || true)
  case $dialed in
    connected | refused | timeout)
      second=$(cat "$tmp/second")
      [ "$second" = "$dialed" ] || got+=" but curl says $second"
      [ "$(jq -r .dial.target <<<"$report")" = "$target" ] || got+=" to the wrong address"
      ;;
  esac
  record "check, $user" "$port" "$title" "$want" "$got"
}

# Ask on the host itself. That mode makes no connection.
host() { # USER PORT TITLE "VERDICT EXIT BLOCKER" "LISTENER DOCKER UFW FILTER" [FLAG...]
  local user=$1 port=$2 title=$3 want="$4 | $5 | not_run" status=0
  shift 5
  report=$(sudo -u "$user" -H reachcheck host "$port" --from "$LAPTOP_IP" --json "$@") || status=$?
  record "host, $user" "$port" "$title" "$want" "$(facts "$status")"
}

# The same port by the LAN address instead of the tailnet one, with curl.
lan() { # PORT TITLE CONNECTION
  report=""
  record "curl, LAN" "$1" "$2" "$3" "$(connect "$HOST_LAN:$1")"
}

serve() { # PORT ADDRESS: a stand-in for any service, Python's web server
  sudo systemd-run --quiet --collect --unit="demo-$1" python3 -m http.server "$1" --bind "$2" --directory /srv
  wait_for 15 "port $1 to listen" sh -c "ss -Hltn 'sport = :$1' | grep -q ."
}

# The part of the last report's fix that matches a pattern. The scenarios below
# do what the fix says, with the text the tool printed, and then ask again.
fix() { # PERL_REGEX
  jq -r .verdict.fix <<<"$report" | grep -oP -m1 "$1"
}

run() {
  echo "    + $*"
  "$@" >/dev/null
}

# Put a policy in force, and wait until curl shows that the host enforces it.
policy() { # PORT CONNECTION, with the policy on stdin
  sudo tee /etc/headscale/policy.json >/dev/null
  run sudo systemctl reload headscale
  wait_for 30 "port $1 to be $2" gets "$HOST_IP:$1" "$2"
}

# Everything on the host that reachcheck reads and that a careless tool could change.
machine() {
  sudo iptables-save | sed '/^#/d; s/\[[0-9:]*\]//'
  sudo ip6tables-save | sed '/^#/d; s/\[[0-9:]*\]//'
  sudo ufw status verbose
  sudo tailscale debug prefs
  docker ps --all --format '{{.ID}} {{.Names}} {{.State}} {{.Ports}}'
  sha256sum ~/.ssh/known_hosts
}

show() { # TITLE COMMAND...
  echo "::group::$1"
  shift
  "$@" || true
  echo "::endgroup::"
}

{
  echo "| | Scenario | Asked | Port | Verdict, exit, blocking layer · listener, docker, ufw, filter · connection |"
  echo "|---|---|---|---|---|"
} >>"$summary"

for port in 8080 8081 8082 8084 8085 8087 8088 8090 8091 8092 8093 8094 9000; do
  [ -z "$(ss -Hltun "sport = :$port")" ] || { echo "port $port is already in use on this runner" >&2; exit 1; }
done

show "Versions" sh -c 'uname -r; tailscale version | head -1; headscale version | head -1; docker version --format "docker {{.Server.Version}}"; ufw version | head -1; iptables --version; ss -V'
show "ufw status verbose" sudo ufw status verbose
show "iptables -S INPUT, ts-input, FORWARD" sh -c 'sudo iptables -S INPUT; sudo iptables -S ts-input; sudo iptables -S FORWARD'
show "The host's packet filter" sh -c 'sudo tailscale debug netmap | jq .PacketFilter'

echo
echo "=== Tailscale as it installs itself: its own chain comes before ufw's"
serve 8080 0.0.0.0
run sudo ufw deny 8080/tcp
machine >"$tmp/before"
check root 8080 "service up, ufw denies the port: Tailscale lets it in before ufw" \
  "reachable 0 -" "open n/a n/a open" connected
lan 8080 "the same port without Tailscale: the ufw rule does work" timeout
host root 8080 "asked on the host: nothing blocks, but nothing connected either" \
  "open_unconfirmed 2 -" "open n/a n/a open"
check member 8080 "without root: ufw stays unknown, the connection settles it" \
  "reachable 0 -" "open n/a unknown open" connected
host member 8080 "without root and without a connection: not determined" \
  "undetermined 2 -" "open n/a unknown open"
check outsider 8080 "no rights at all: three layers stay unknown" \
  "reachable 0 -" "open unknown unknown unknown" connected
host outsider 8080 "no rights and no connection: not determined" \
  "undetermined 2 -" "open unknown unknown unknown"
machine >"$tmp/after"
report=$(diff "$tmp/before" "$tmp/after" || true)
record "-" 8080 "after those six runs of reachcheck, nothing on the host has changed" "read-only" "$([ -z "$report" ] && echo read-only || echo changed)"

check root 8081 "nothing listens on the port" \
  "blocked 1 listener" "blocked n/a n/a open" refused
run serve 8081 0.0.0.0
check root 8081 "after a service is started there" \
  "reachable 0 -" "open n/a n/a open" connected

serve 8082 127.0.0.1
check root 8082 "the service listens on loopback only" \
  "blocked 1 listener" "blocked n/a n/a open" refused
address=$(fix 'Tailscale address \K[0-9.]+')
run sudo systemctl stop demo-8082
run serve 8082 "$address"
check root 8082 "after the printed fix: it listens on the Tailscale address" \
  "reachable 0 -" "open n/a n/a open" connected

check root 8083 "Docker publishes the port on 127.0.0.1 only" \
  "blocked 1 listener" "blocked blocked n/a open" refused

serve 9000 0.0.0.0
{
  echo '$ reachcheck check root@myhost 9000'
  status=0
  on_laptop reachcheck check root@myhost 9000 || status=$?
  echo "$status" >"$tmp/status"
} >"$tmp/transcript" &
transcript=$!
check root 9000 "the ACL has no rule for the port" \
  "blocked 1 tailscale_filter" "open n/a n/a blocked" timeout
rule=$(fix 'for example \K\{.*?\]\}')
host member 9000 "the same block, asked on the host without root" \
  "blocked 1 tailscale_filter" "open n/a unknown blocked"
wait "$transcript"
report=$(sed -n '/^\$ reachcheck check root@myhost 9000$/,/^```$/p' ../README.md | sed '$d' | diff - "$tmp/transcript" || true)
record "text" 9000 "the README's transcript is what it really prints" "same text, exit 1" \
  "$([ -z "$report" ] && echo same || echo different) text, exit $(cat "$tmp/status")"
echo "    + add to the policy: $rule"
jq --argjson rule "$rule" '.acls += [$rule]' policy.json | policy 9000 connected
check root 9000 "after the printed fix: the rule is in the ACL" \
  "reachable 0 -" "open n/a n/a open" connected
host root 9000 "that rule lets in TCP only: UDP on the same port stays blocked" \
  "blocked 1 listener" "blocked n/a n/a blocked" --proto udp
policy 9000 timeout <policy.json
check root 9000 "the rule is taken out of the ACL again" \
  "blocked 1 tailscale_filter" "open n/a n/a blocked" timeout

run sudo tailscale set --shields-up
check root 8080 "Tailscale's shields-up is on" \
  "blocked 1 tailscale_filter" "open n/a n/a blocked" timeout
run bash -c "$(fix 'sudo tailscale set [^ ]+')"
check root 8080 "after the printed fix: shields-up is off" \
  "reachable 0 -" "open n/a n/a open" connected

serve 8090 ::
check root 8090 "an IPv6 peer: ip6tables is not read, so ufw is unknown" \
  "reachable 0 -" "open n/a unknown open" connected --from "$LAPTOP_IP6"

sudo systemd-run --quiet --collect --unit=demo-8091 python3 -c \
  'import signal, socket; s = socket.socket(type=socket.SOCK_DGRAM); s.bind(("0.0.0.0", 8091)); signal.pause()'
wait_for 15 "UDP port 8091" sh -c "ss -Hlun 'sport = :8091' | grep -q ."
check root 8091 "a UDP port: no connection is attempted" \
  "open_unconfirmed 2 -" "open n/a n/a open" not_run --proto udp

peerapi=$(tailscale status --json | jq -r '.Self.PeerAPIURL[0]' | grep -oE '[0-9]+$')
check root "$peerapi" "tailscaled's own PeerAPI port: no rule in the list, admitted anyway" \
  "reachable 0 -" "open n/a n/a unknown" connected

echo
echo "=== Answers that must not be counted"
check root 8080 "asked about another peer: a connection from this one proves nothing about it" \
  "blocked 1 tailscale_filter" "open n/a n/a blocked" mismatch --from 100.64.0.77
check root 9000 "the same when the attempt fails: that proves nothing about another peer either" \
  "blocked 1 tailscale_filter" "open n/a n/a blocked" error --from 100.64.0.77
printf '#!/bin/sh\nexec reachcheck host 22 --from %s --json\n' "$LAPTOP_IP" | sudo tee /usr/local/bin/wrong-question >/dev/null
sudo chmod 755 /usr/local/bin/wrong-question
check root 8080 "the host answers a different question: thrown away, --dial is not used" \
  "undetermined 2 -" "unknown unknown unknown unknown" not_run --remote-bin wrong-question --dial "$HOST_IP"
printf '#!/bin/sh\necho Welcome to myhost\nreachcheck "$@"\nexit 0\n' | sudo tee /usr/local/bin/wrong-exit >/dev/null
printf '#!/bin/bash\nset -o pipefail\nreachcheck "$@" | sed "s/\\"version\\": .*/\\"version\\": \\"1.0.1\\"/"\n' | sudo tee /usr/local/bin/older-version >/dev/null
sudo chmod 755 /usr/local/bin/wrong-exit /usr/local/bin/older-version
check root 9000 "the host reports a block, but behind a banner and with exit 0: thrown away, --dial is not used" \
  "undetermined 2 -" "unknown unknown unknown unknown" not_run --remote-bin wrong-exit --dial "$HOST_IP"
check root 8080 "the report says it is from an older reachcheck: thrown away, --dial is not used" \
  "undetermined 2 -" "unknown unknown unknown unknown" not_run --remote-bin older-version --dial "$HOST_IP"
check root 8080 "no reachcheck on the host, address given with --dial" \
  "reachable 0 -" "unknown unknown unknown unknown" connected --remote-bin no-such-program --dial "$HOST_IP"
check nobody 8080 "the ssh login is refused" \
  "undetermined 2 -" "unknown unknown unknown unknown" not_run
{ sleep 1; status=0; sudo reachcheck host 8080 --json 2>/dev/null || status=$?; echo "$status" >"$tmp/status"; } | true
report=""
record "host, root" 8080 "nobody is left to read the report: exit 2, not a death by signal" "exit 2" "exit $(cat "$tmp/status")"

echo
echo "=== Rules outside the four layers"
run sudo iptables -I DOCKER-USER -i tailscale0 -j DROP
check root 8086 "a DROP in Docker's DOCKER-USER chain: Tailscale's forward chain comes first" \
  "reachable 0 -" "open open n/a open" connected
run sudo iptables -I INPUT -p tcp --dport 8080 -m comment --comment 'keep out' -j DROP
check root 8080 "a hand-written iptables rule ahead of Tailscale's chain" \
  "undetermined 2 -" "open n/a unknown open" timeout
run sudo iptables -D INPUT -p tcp --dport 8080 -m comment --comment 'keep out' -j DROP

echo
echo "=== Tailscale with --netfilter-mode=off: ufw is in the path"
run sudo tailscale set --netfilter-mode=off
wait_for 20 "Tailscale to remove its chains" sh -c '! sudo iptables -S INPUT | grep -q ts-input'
show "iptables -S INPUT" sudo iptables -S INPUT
check root 8086 "the same DROP in DOCKER-USER, now consulted: outside the four layers" \
  "disagreement 3 -" "open open n/a open" timeout
run sudo iptables -D DOCKER-USER -i tailscale0 -j DROP
run sudo ufw deny 8086/tcp
check root 8086 "Docker publishes the port: ufw's deny rule is bypassed" \
  "reachable 0 -" "open open n/a open" connected
check root 8086 "the same for an IPv6 peer: Docker's proxy on the host answers, and ufw does stop that" \
  "undetermined 2 -" "open open unknown open" timeout --from "$LAPTOP_IP6"
check root 8083 "Docker publishes it on 127.0.0.1 only, with ufw in the path" \
  "blocked 1 listener" "blocked blocked n/a open" timeout
cp compose.yaml "$tmp/compose.yaml"
from=$(fix 'port mapping "\K[^"]+') to=$(fix 'port mapping "[^"]+" to "\K[^"]+')
echo "    + in the Compose file: \"$from\" becomes \"$to\""
sed -i "s/\"$from\"/\"$to\"/" "$tmp/compose.yaml"
docker compose --progress quiet --file "$tmp/compose.yaml" up --detach --wait
check root 8083 "after the printed fix: published on the Tailscale address, ufw untouched" \
  "reachable 0 -" "open open n/a open" connected

serve 8084 0.0.0.0
check root 8084 "ufw's default policy denies it" \
  "blocked 1 ufw" "open n/a blocked open" timeout
command=$(fix 'sudo ufw allow [a-z0-9. ]+(?= \()')
check member 8084 "the same block without root: unknown, not guessed" \
  "undetermined 2 -" "open n/a unknown open" timeout
run bash -c "$command"
check root 8084 "after the printed fix: a ufw allow rule on tailscale0" \
  "reachable 0 -" "open n/a open open" connected
host root 8084 "that rule is for the one peer: another stays blocked" \
  "blocked 1 ufw" "open n/a blocked blocked" --from 100.64.0.77
serve 8085 0.0.0.0
run sudo ufw deny 8085/tcp
check root 8085 "an explicit ufw deny rule" \
  "blocked 1 ufw" "open n/a blocked open" timeout
run bash -c "$(fix 'sudo ufw insert 1 [a-z0-9. ]+(?= \()')"
check root 8085 "after the printed fix: the allow rule comes first" \
  "reachable 0 -" "open n/a open open" connected
host root 22 "ufw allow OpenSSH: the profile's port is read, and only the ACL is in the way" \
  "blocked 1 tailscale_filter" "open n/a open blocked"
serve 8092 0.0.0.0
run sudo ufw limit 8092/tcp
check root 8092 "a ufw LIMIT rule counts as allow" \
  "reachable 0 -" "open n/a open open" connected
serve 8093 0.0.0.0
run sudo ufw deny in on tailscale+ to any port 8093 proto tcp
run sudo ufw allow 8093/tcp
check root 8093 "a ufw deny rule on tailscale+, every interface whose name starts that way" \
  "blocked 1 ufw" "open n/a blocked open" timeout
serve 8094 0.0.0.0
printf '[Office ALLOW List]\ntitle=Office\ndescription=Office\nports=8094/tcp\n' | sudo tee /etc/ufw/applications.d/office >/dev/null
run sudo ufw deny 'Office ALLOW List'
run sudo ufw allow 8094/tcp
check root 8094 "a ufw deny rule for a profile with the word ALLOW in its name" \
  "blocked 1 ufw" "open n/a blocked open" timeout
run sudo ufw deny from "$LAPTOP_IP6" to any port 8090 proto tcp
run sudo ufw allow 8090/tcp
check root 8090 "a ufw deny rule for one IPv6 address, which ufw lists without (v6): not called open" \
  "undetermined 2 -" "open n/a unknown open" timeout --from "$LAPTOP_IP6"
show "ufw status verbose" sudo ufw status verbose
run sudo tailscale set --netfilter-mode=on
wait_for 20 "Tailscale to put its chains back" sh -c 'sudo iptables -S INPUT | grep -q ts-input'

echo
echo "=== Tailscale not running on the host"
run sudo tailscale down
host root 8080 "Tailscale is stopped, and ufw denies the port: Tailscale is the blocker, not ufw" \
  "blocked 1 tailscale_filter" "open n/a unknown blocked"
run bash -c "$(fix 'sudo tailscale up')"
check root 8080 "after the printed fix: Tailscale is up" \
  "reachable 0 -" "open n/a n/a open" connected
run sudo systemctl stop tailscaled
host root 8080 "tailscaled is not running at all, so its state cannot be read" \
  "undetermined 2 -" "open n/a unknown unknown"
run sudo systemctl start tailscaled

echo
echo "=== Docker with its userland proxy off"
# live-restore first, so that restarting Docker leaves the laptop running
echo '{"live-restore": true}' | sudo tee /etc/docker/daemon.json >/dev/null
run sudo systemctl reload docker
wait_for 10 "live-restore" sh -c "docker info --format '{{.LiveRestoreEnabled}}' | grep -q true"
echo '{"live-restore": true, "userland-proxy": false}' | sudo tee /etc/docker/daemon.json >/dev/null
run sudo systemctl restart docker
images=$(docker compose --file compose.yaml config --images)
nginx=${images%%$'\n'*} # not "| head -1": docker exits 255 when head closes the pipe early
run docker run --detach --name everywhere --publish 8087:80 "$nginx"
run docker run --detach --name loopback --publish 127.0.0.1:8088:80 "$nginx"
wait_for 20 "nginx" curl -fsS http://127.0.0.1:8087/
show "Sockets on 8087 and 8088" sudo ss -Hltnp 'sport = :8087 or sport = :8088'
check root 8087 "published on every interface: dockerd holds the socket itself" \
  "reachable 0 -" "open open n/a open" connected
check root 8088 "published on 127.0.0.1 only" \
  "blocked 1 listener" "blocked blocked n/a open" refused

show "The table in the job summary, as text" cat "$summary"
echo
echo "$rows scenarios, $failed failed"
[ "$failed" -eq 0 ]
