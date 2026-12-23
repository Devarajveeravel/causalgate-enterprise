#!/usr/bin/env bash
# Build substitute base images when Docker Hub is unreachable (air-gapped hosts, registry mirrors only).
#   cg-local/ubuntu-python:3.12-noble  Ubuntu 24.04 minbase + CPython 3.12 + venv, from the Ubuntu archive
#   cg-local/node:22-noble             the above + a Node.js 22 install copied from this host (NODE_HOME)
# Requirements: root, debootstrap, a reachable Ubuntu mirror (UBUNTU_MIRROR) and a Node 22 install.
# The official images remain the Dockerfile defaults; this is only a fallback for restricted build hosts.
set -euo pipefail
MIRROR=${UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu/}
NODE_HOME=${NODE_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if ! docker image inspect cg-local/ubuntu-python:3.12-noble >/dev/null 2>&1; then
  debootstrap --variant=minbase --components=main,universe \
    --include=python3.12,python3.12-venv,python3-pip-whl,python-is-python3,ca-certificates,passwd \
    noble "$WORK/rootfs" "$MIRROR"
  rm -rf "$WORK/rootfs/var/cache/apt/archives/"*.deb "$WORK/rootfs/var/lib/apt/lists/"*
  tar -C "$WORK/rootfs" -c . | docker import -c 'ENV LANG=C.UTF-8' -c 'CMD ["/bin/bash"]' - \
    cg-local/ubuntu-python:3.12-noble
fi

if ! docker image inspect cg-local/node:22-noble >/dev/null 2>&1; then
  grep -q '^v22\.' <<<"$("$NODE_HOME/bin/node" --version)" || { echo "Node 22 required at $NODE_HOME" >&2; exit 1; }
  mkdir -p "$WORK/node" && cp -a "$NODE_HOME" "$WORK/node/node22"
  # shellcheck disable=SC2016 # $PATH must reach the Dockerfile literally
  printf 'FROM cg-local/ubuntu-python:3.12-noble\nCOPY node22 /usr/local/node22\nENV PATH=/usr/local/node22/bin:$PATH\n' \
    > "$WORK/node/Dockerfile"
  docker build -q -t cg-local/node:22-noble "$WORK/node"
fi
docker image ls --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep '^cg-local/'
