#!/usr/bin/env bash
set -euo pipefail

readonly i2pd_image="${I2PD_IMAGE:-purplei2p/i2pd:release-3.0.0.1}"
readonly network_name="ivnp-i2pd-interop"
readonly subnet="198.51.101.0/24"
readonly gateway_ip="198.51.101.1"
readonly i2pd_ip="198.51.101.2"
readonly net_id="109"
readonly sam_port="17656"
readonly container_name="ivnp-i2pd-interop-$$"

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly repo_root=$(cd -- "${script_dir}/.." && pwd)

for cmd in docker go; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'required command not found: %s\n' "$cmd" >&2
    exit 127
  fi
done

data_dir=$(mktemp -d "${TMPDIR:-/tmp}/ivnp-i2pd-interop.XXXXXX")
readonly data_dir
chmod 0777 -- "$data_dir"

cleanup() {
  local status=$?
  trap - EXIT
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  docker network rm "$network_name" >/dev/null 2>&1 || true
  rm -rf -- "$data_dir" || true
  exit "$status"
}
trap cleanup EXIT

if docker network inspect "$network_name" >/dev/null 2>&1; then
  docker network rm "$network_name" >/dev/null 2>&1 || true
fi

docker network create \
  --internal \
  --subnet "$subnet" \
  --gateway "$gateway_ip" \
  "$network_name" >/dev/null

cat >"${data_dir}/i2pd.conf" <<EOF
log = stdout
loglevel = warn
daemon = false
netid = ${net_id}
ipv4 = true
ipv6 = false
nat = false
host = ${i2pd_ip}
address4 = ${i2pd_ip}
port = 17001
bandwidth = X
share = 100
floodfill = true

[ntcp2]
enabled = true
published = true
port = 17001

[ssu2]
enabled = true
published = true
port = 17001

[reseed]
file = /home/i2pd/data/disabled.su3
threshold = 0
verify = false

[upnp]
enabled = false

[http]
enabled = true
address = ${i2pd_ip}
port = 17070

[httpproxy]
enabled = false

[socksproxy]
enabled = false

[sam]
enabled = true
address = ${i2pd_ip}
port = ${sam_port}
EOF
chmod 0644 -- "${data_dir}/i2pd.conf"

# Clear DEFAULT_ARGS so the image entrypoint does not pass a duplicate --datadir flag.
docker run -d \
  --name "$container_name" \
  --user "$(id -u):$(id -g)" \
  --network "$network_name" \
  --ip "$i2pd_ip" \
  -e DEFAULT_ARGS= \
  -v "${data_dir}:/home/i2pd/data" \
  "$i2pd_image" \
  --conf=/home/i2pd/data/i2pd.conf \
  --datadir=/home/i2pd/data >/dev/null

sam_ready() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 1 bash -c "exec 3<>/dev/tcp/${i2pd_ip}/${sam_port}" >/dev/null 2>&1
    return $?
  fi
  bash -c "exec 3<>/dev/tcp/${i2pd_ip}/${sam_port}" >/dev/null 2>&1
}

ready=0
for _ in $(seq 1 60); do
  running=$(docker inspect -f '{{.State.Running}}' "$container_name" 2>/dev/null || printf 'false')
  if [[ "$running" != "true" ]]; then
    printf 'i2pd container exited before becoming ready:\n' >&2
    docker logs "$container_name" >&2 || true
    exit 1
  fi
  if [[ -s "${data_dir}/router.info" ]] && sam_ready; then
    ready=1
    break
  fi
  sleep 0.5
done

if [[ "$ready" -ne 1 ]]; then
  printf 'timed out waiting for %s/router.info and SAM %s:%s:\n' "$data_dir" "$i2pd_ip" "$sam_port" >&2
  docker logs "$container_name" >&2 || true
  exit 1
fi

cd -- "$repo_root"
if ! env \
  IVNP_I2PD_INTEROP=1 \
  IVNP_I2PD_ROUTER_INFO="${data_dir}/router.info" \
  IVNP_I2PD_DATA_DIR="${data_dir}" \
  IVNP_I2PD_HOST="${i2pd_ip}" \
  IVNP_I2PD_SAM_ADDR="${i2pd_ip}:${sam_port}" \
  IVNP_LOCAL_HOST="${gateway_ip}" \
  IVNP_I2PD_NETID="${net_id}" \
  go test -tags i2pdinterop -v -count=1 -timeout=5m ./tests/integration; then
  printf 'i2pd interop suite failed; container logs:\n' >&2
  docker logs "$container_name" >&2 || true
  exit 1
fi
