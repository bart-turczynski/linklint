#!/usr/bin/env bash
# linklint — offline backup: git history + the `.fp/` folder, verified.
#
# WHY THIS EXISTS
#
#   1. Git history — captured by `git bundle --all`. `main` is also on GitLab,
#      so this protects against a bad local git operation or a bad merge.
#   2. `.fp/` — this clone's folder for fp, the tracker used before GitLab
#      Issues. Git ignores it, so no bundle contains it. It holds the settings
#      and extensions only: fp keeps the archived issues outside the clone, and
#      this script does NOT copy them.
#
# It also verifies the bundle after writing it. An unverified backup is a
# guess — the same fail-closed doctrine the codebase applies to inspection
# results (docs/architecture.md 1.1).
#
# SCOPE, DECIDED: same-volume only. `~/Projects/linklint-backups` sits on the
# same filesystem as the working copy, so these archives protect against a bad
# git operation, a bad merge, or a deleted `.fp/` — NOT against losing the
# disk. That residual is accepted deliberately; do not re-propose an
# off-volume or remote destination. The `<dir>` argument stays for writing an
# extra copy elsewhere on this volume, not as a hint to leave it.
#
# Usage:
#   ./tools/backup.sh            # write to the default directory
#   ./tools/backup.sh <dir>      # write to another directory on this volume
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest_dir="${1:-$HOME/Projects/linklint-backups}"
stamp="$(date +%Y%m%d-%H%M)"

mkdir -p "$dest_dir"
cd "$repo_root"

bundle="$dest_dir/linklint-$stamp.bundle"
git bundle create "$bundle" --all >/dev/null 2>&1
git bundle verify "$bundle" >/dev/null 2>&1 || {
  echo "backup: FAILED — bundle does not verify, removing $bundle" >&2
  rm -f "$bundle"
  exit 1
}
echo "backup: git    $bundle ($(du -h "$bundle" | cut -f1), verified)"

if [[ -d "$repo_root/.fp" ]]; then
  tracker="$dest_dir/linklint-fp-$stamp.tar.gz"
  tar -czf "$tracker" -C "$repo_root" .fp
  tar -tzf "$tracker" >/dev/null || {
    echo "backup: FAILED — tracker archive does not read back" >&2
    rm -f "$tracker"
    exit 1
  }
  echo "backup: fp     $tracker ($(du -h "$tracker" | cut -f1), verified)"
else
  echo "backup: WARNING — no .fp/ directory; tracker state was NOT backed up" >&2
fi

echo "backup: done   $(ls -1 "$dest_dir"/*.bundle 2>/dev/null | wc -l | tr -d ' ') bundle(s) in $dest_dir"
