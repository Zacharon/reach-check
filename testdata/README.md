# Test fixtures

Every file here is synthetic. None is a capture from a real machine.

- The addresses are documentation or deliberately fake values: `100.64.0.1` is
  "the host", `100.64.0.2` "the client", `100.64.0.3` "another peer",
  `192.0.2.10` "a LAN address", and `fd7a:115c:a1e0::1` and friends are the same
  roles inside Tailscale's public IPv6 prefix.
- `ss_*.txt`, `docker_containers.json`, `ts_status.json`, `ts_prefs.json` and
  `ts_matches.json` follow the shape of real output that was looked at on a
  real host during development (Tailscale 1.104.7, the Docker Engine API,
  iproute2 `ss`). Names, addresses, ports and process names were written by
  hand.
- `ufw_*.txt` and `iptables_*.txt` were first written from the documented
  output formats and Tailscale's source code, without having seen real output.
  The CI host has since printed the real thing (`e2e/`, Ubuntu 24.04, ufw
  0.36.2, iptables 1.8.10, Tailscale 1.106.6). `ufw_app_profile_verbose.txt` and
  `iptables_ts_input_1.106.txt` follow what it printed, with names and ports
  written by hand. `ufw_app_profile.txt` shows a profile the way plain `ufw
  status` does. The tool runs `ufw status verbose`, which never prints that, so
  the file stands for a line the tool must not guess about.
- `golden_*.json` are reports this program produced from the fixtures above.
  They pin the JSON shape. Regenerate with `go test -run Golden -update`.

Raw captures from a real machine never go in this repository.
