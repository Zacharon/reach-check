# shellcheck shell=bash disable=SC2034
# Shared by setup.sh and scenarios.sh.

# Both scripts rewrite the firewall, the Docker setup and the Tailscale setup of
# the machine they run on. They are for a machine that is thrown away afterwards.
if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "refusing to run: this rewrites the machine's firewall, Docker and Tailscale setup, and is only for a GitHub-hosted runner" >&2
  exit 1
fi

HOST_LAN=172.17.0.1             # the host on Docker's bridge: how the laptop reaches it without Tailscale
HOST_IP=100.64.0.1              # headscale hands out addresses in order, and the host registers first
HOST_IP6=fd7a:115c:a1e0::1
LAPTOP_IP=100.64.0.2
LAPTOP_IP6=fd7a:115c:a1e0::2
CONTROL=https://$HOST_LAN:8443

# When anything fails, end with what the services had to say about it.
service_logs() {
  [ "$?" -ne 0 ] || return 0
  echo "::group::Service logs"
  sudo journalctl --no-pager --output cat --lines 60 --unit headscale || true
  sudo journalctl --no-pager --output cat --lines 40 --unit tailscaled || true
  docker logs --tail 20 laptop || true
  echo "::endgroup::"
}
trap service_logs EXIT

wait_for() { # SECONDS WHAT COMMAND...
  local deadline=$((SECONDS + $1)) limit=$1 what=$2
  shift 2
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS >= deadline)); then
      echo "gave up after ${limit}s waiting for: $what" >&2
      return 1
    fi
    sleep 0.5
  done
}

# Run a command "on the laptop": in the network namespace of the laptop's
# container, so with its interfaces, its routes and its tailnet address. The
# program itself is the runner's own.
on_laptop() {
  laptop_pid=${laptop_pid:-$(docker inspect -f '{{.State.Pid}}' laptop)}
  sudo nsenter --net="/proc/$laptop_pid/ns/net" --setuid="$(id -u)" --setgid="$(id -g)" "$@"
}
