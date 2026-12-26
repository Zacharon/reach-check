#!/usr/bin/env bash
# Turn a throwaway GitHub runner into the kind of host reachcheck is for, with
# real software and no fixtures:
#
#   myhost   100.64.0.1   this runner: ufw on, Docker, tailscaled, sshd
#   laptop   100.64.0.2   the second node: the official Tailscale container
#
# The tailnet's control server and relay (headscale) run here as well, so the
# job needs no Tailscale account, no key and no secret.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. ./lib.sh

TAILSCALE_DEB=https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.6_amd64.deb
TAILSCALE_SHA256=b6be8819e3c19ce4eaa9abb0e65a7bf4bd795087232f03499fb1320b09492603 # from the repository's Packages file
HEADSCALE_DEB=https://github.com/juanfont/headscale/releases/download/v0.29.9/headscale_0.29.9_linux_amd64.deb
HEADSCALE_SHA256=cfda760efbbc2d619e02a4054a9eca5ac52797acb7120a0845d43535e816e0b5 # from the release's checksums.txt
LAPTOP_IMAGE=tailscale/tailscale:v1.106.6@sha256:b6f00ab1c0a8423591e587847c58ac21f64c043fc644a161a7f85791dbd94f45

tmp=$(mktemp -d)

fetch() { # URL SHA256 FILE
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum --check --quiet
}

echo "::group::Downloads, all pinned by checksum"
jobs=()
fetch "$TAILSCALE_DEB" "$TAILSCALE_SHA256" "$tmp/tailscale.deb" & jobs+=($!)
fetch "$HEADSCALE_DEB" "$HEADSCALE_SHA256" "$tmp/headscale.deb" & jobs+=($!)
docker pull --quiet "$LAPTOP_IMAGE" & jobs+=($!)
docker compose --file compose.yaml pull --quiet & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job"; done
echo "::endgroup::"

echo "::group::ufw: allow ssh first, then Tailscale and headscale, then turn it on"
ip -4 -brief address show docker0 | grep -qF "$HOST_LAN/16"
sudo ufw allow OpenSSH
sudo ufw allow 41641/udp comment 'Tailscale, direct connections'
sudo ufw allow in on docker0 to any port 8443 proto tcp comment 'headscale'
sudo ufw allow in on docker0 to any port 3478 proto udp comment 'headscale relay (STUN)'
sudo ufw --force enable
echo "::endgroup::"

echo "::group::Containers, before Tailscale: a new Docker network makes tailscaled reconnect"
docker compose --progress quiet --file compose.yaml up --detach --wait
docker ps --format '{{.Names}}\t{{.Ports}}'
echo "::endgroup::"

echo "::group::headscale: the tailnet's control server and relay"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj /CN=headscale -addext "subjectAltName=IP:$HOST_LAN" -keyout "$tmp/tls.key" -out "$tmp/tls.crt"
sudo cp "$tmp/tls.crt" /usr/local/share/ca-certificates/headscale.crt
sudo update-ca-certificates
# The package starts the service right away with an example configuration. Hold
# it back until ours is in place.
sudo systemctl mask --runtime headscale.service
sudo dpkg --install "$tmp/headscale.deb"
sudo install -m 644 headscale.yaml /etc/headscale/config.yaml
sudo install -m 644 policy.json "$tmp/tls.crt" /etc/headscale/
sudo install -o headscale -g headscale -m 600 "$tmp/tls.key" /etc/headscale/
sudo systemctl unmask --runtime headscale.service
sudo systemctl start headscale
wait_for 30 "headscale to answer" curl -fsS "$CONTROL/health"
sudo headscale users create ci
key=$(sudo headscale preauthkeys create --user 1 --reusable --output json | jq -r .key)
echo "::endgroup::"

echo "::group::Tailscale on the host, then on the laptop"
sudo dpkg --install "$tmp/tailscale.deb"
sudo tailscale up --login-server="$CONTROL" --auth-key="$key" --hostname=myhost --accept-dns=false --timeout=60s
docker run --detach --name laptop --hostname laptop \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --volume "$tmp/tls.crt:/headscale.crt:ro" --env SSL_CERT_FILE=/headscale.crt \
  --env TS_USERSPACE=false --env TS_STATE_DIR=/var/lib/tailscale --env TS_HOSTNAME=laptop \
  --env TS_AUTHKEY="$key" --env TS_EXTRA_ARGS="--login-server=$CONTROL" \
  "$LAPTOP_IMAGE"
wait_for 60 "the laptop to reach the host over the tailnet" docker exec laptop tailscale ping -c 1 "$HOST_IP"
[ "$(tailscale ip -4)" = "$HOST_IP" ]
[ "$(docker exec laptop tailscale ip -4)" = "$LAPTOP_IP" ]
docker exec laptop tailscale status
echo "::endgroup::"

echo "::group::The README's install line, as written: it installs the latest release"
(cd "$tmp" && bash -euxc "$(grep -m1 '^curl .*reachcheck-linux-amd64' "$OLDPWD/../README.md")")
reachcheck version
echo "::endgroup::"

echo "::group::reachcheck from this commit on both nodes, and three ssh logins on the host"
# root      can read every layer
# member    is in the docker group and is Tailscale's operator user, but is not root
# outsider  is an ordinary user with no rights to any of it
sudo install -m 755 ../dist/reachcheck-linux-amd64 /usr/local/bin/reachcheck
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
for user in root member outsider; do
  id "$user" >/dev/null 2>&1 || sudo useradd --create-home --shell /bin/bash "$user"
  home=$(getent passwd "$user" | cut -d: -f6)
  sudo install -d -o "$user" -g "$user" -m 700 "$home/.ssh"
  sudo install -o "$user" -g "$user" -m 600 ~/.ssh/id_ed25519.pub "$home/.ssh/authorized_keys"
done
sudo usermod -aG docker member
sudo tailscale set --operator=member
printf 'Host myhost\n  HostName %s\n' "$HOST_LAN" >>~/.ssh/config
echo "$HOST_LAN $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >>~/.ssh/known_hosts
on_laptop true
jobs=()
for user in root member outsider; do
  on_laptop ssh -o BatchMode=yes "$user@myhost" id & jobs+=($!)
done
for job in "${jobs[@]}"; do wait "$job"; done
echo "::endgroup::"
