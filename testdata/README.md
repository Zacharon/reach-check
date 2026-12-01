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
- `ufw_*.txt` and `iptables_*.txt` follow the documented output formats of
  `ufw status verbose` and `iptables -S`, and the rules Tailscale's source code
  installs in its `ts-input` chain. They were **not** modelled on a real
  capture: reading either needs root, which was not available on the real
  host. See "What was verified" in the top-level README.
- `golden_*.json` are reports this program produced from the fixtures above.
  They pin the JSON shape. Regenerate with `go test -run Golden -update`.

Raw captures from a real machine never go in this repository.
