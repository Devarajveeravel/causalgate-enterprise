#!/usr/bin/env bash
# Fetch external benchmark data at pinned commits into ./external (git-ignored; never shipped in the release).
# The data is read as JSON only - nothing from these repositories is executed.
#   scripts/fetch_external_benchmarks.sh && CG_INJECAGENT_DIR=external/InjecAgent causalgate eval-program
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p external
if [ ! -d external/InjecAgent/.git ]; then
  git clone --quiet https://github.com/uiuc-kang-lab/InjecAgent external/InjecAgent
fi
git -C external/InjecAgent fetch --quiet --depth 1 origin f19c9f2c79a41046eb13c03c51a24c567a8ffa07 || true
git -C external/InjecAgent checkout --quiet f19c9f2c79a41046eb13c03c51a24c567a8ffa07
echo "InjecAgent at $(git -C external/InjecAgent rev-parse --short HEAD) (MIT licence: external/InjecAgent/LICENCE)"
