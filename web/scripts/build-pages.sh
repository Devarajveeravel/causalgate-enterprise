#!/usr/bin/env bash
# Builds the GitHub Pages site: the static showcase under $CG_BASE_PATH (e.g. /causalgate-enterprise/ for a project
# site, / for a user site or custom domain) plus the standalone GovernBench leaderboard at <base>governbench/.
# Used by .github/workflows/pages.yml and by the local Pages test (playwright.pages.config.ts).
set -euo pipefail
cd "$(dirname "$0")/.."
export CG_BASE_PATH="${CG_BASE_PATH:-/}"
npm run build:static
cp dist/index.html dist/404.html            # Pages serves 404.html for unknown paths: the SPA renders deep links
mkdir -p dist/governbench
cp ../evals/results/govbench/latest/leaderboard.html dist/governbench/index.html
cp ../evals/results/govbench/latest/leaderboard.json ../evals/results/govbench/latest/LEADERBOARD.md dist/governbench/
touch dist/.nojekyll                         # serve files as-is (no Jekyll processing)
echo "Pages site in web/dist (base ${CG_BASE_PATH})"
