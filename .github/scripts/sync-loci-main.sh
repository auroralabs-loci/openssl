#!/usr/bin/env bash
set -euo pipefail

# Ensures loci/main-{sha} branch exists with up-to-date loci-analysis.yml and LOCI_OVERLAY_FILES
# (utils.sh, e.g. .loci/contract.yaml) from overlay
#
# Usage: sync-loci-main.sh <base_sha>
#
# Required environment variables:
#   GITHUB_ACTOR - actor for git config
#
# Assumes:
#   - refs/remotes/origin/overlay is already fetched
#   - git user config is already set
#
# Output: prints the branch name to stdout
# Exit codes:
#   0 = branch was already up-to-date (no changes made)
#   1 = branch was created or updated

SCRIPT_DIR="$(dirname "$0")"
source "$SCRIPT_DIR/utils.sh"

base_sha="$1"
short_sha="${base_sha:0:7}"

# Files every loci/main-* (and main) branch carries from overlay.
synced_files=(.github/workflows/loci-analysis.yml "${LOCI_OVERLAY_FILES[@]}")

# Callers capture stdout as the branch name, so git's output goes to stderr.
exec 3>&1 1>&2
loci_main_branch="loci/main-${short_sha}"

# Lists the workflow files other than loci-analysis.yml in <tree-ish>.
upstream_workflows() {
  git ls-tree -r --name-only "$1" -- .github/workflows/ 2>/dev/null | grep -vxF .github/workflows/loci-analysis.yml || true
}

# Commits the overlay's synced_files onto the checked-out branch. With MANUAL_ONLY=true it also
# removes upstream's workflows, so pushing the branch (or a PR into it) never starts upstream CI.
commit_overlay_workflow() {
  local path
  # --staged: upstream .gitignore can ignore .github (opencv's '.*'), and 'git add' would then skip it
  for path in "${synced_files[@]}"; do
    git cat-file -e "refs/remotes/origin/overlay:${path}" 2>/dev/null || continue
    git restore --source refs/remotes/origin/overlay --staged --worktree -- "$path"
  done
  if [ "${MANUAL_ONLY:-}" = "true" ]; then
    upstream_workflows HEAD | tr '\n' '\0' | xargs -0r git rm -q --
  fi
  if ! git diff --cached --quiet; then
    git commit -m "Add LOCI overlay files (loci-analysis.yml, .loci/)"
  fi
}

# Update main branch if base_sha is newer than what's already there
if ! git merge-base --is-ancestor "$base_sha" "refs/remotes/origin/main" 2>/dev/null; then
  echo "Commit ${base_sha} not in main. Updating main branch." >&2
  git checkout -B main "$base_sha"
  commit_overlay_workflow
  git push origin "main:refs/heads/main" --force
fi

if git ls-remote --exit-code --heads origin "refs/heads/${loci_main_branch}" &>/dev/null; then
  git fetch origin "${loci_main_branch}:refs/remotes/origin/${loci_main_branch}" 2>/dev/null || true

  changed_files=""
  for path in "${synced_files[@]}"; do
    overlay_hash=$(git rev-parse -q --verify "refs/remotes/origin/overlay:${path}" 2>/dev/null || true)
    branch_hash=$(git rev-parse -q --verify "refs/remotes/origin/${loci_main_branch}:${path}" 2>/dev/null || true)
    [ "$overlay_hash" = "$branch_hash" ] || changed_files="${changed_files} ${path}"
  done

  stale_upstream=""
  if [ "${MANUAL_ONLY:-}" = "true" ]; then
    stale_upstream=$(upstream_workflows "refs/remotes/origin/${loci_main_branch}")
  fi

  if [ -z "$changed_files" ] && [ -z "$stale_upstream" ]; then
    git checkout origin/overlay -- . && git reset -q
    echo "$loci_main_branch" >&3
    exit 0 # branch is up-to-date
  fi

  if [ -n "$stale_upstream" ]; then
    echo "Branch ${loci_main_branch} still carries upstream workflows (MANUAL_ONLY). Updating." >&2
  else
    echo "Branch ${loci_main_branch} exists but overlay files changed:${changed_files}. Updating." >&2
  fi
else
  echo "Creating ${loci_main_branch} from commit: ${base_sha}." >&2
fi

#--------------------------------------------------#
git checkout -B "${loci_main_branch}" "${base_sha}"
#--------------------------------------------------#

commit_overlay_workflow
git push origin "${loci_main_branch}" --force

#--------------------------------------------------#
# Unstaged, or the next branch this run creates commits the restored scripts with it.
git checkout origin/overlay -- . && git reset -q
#--------------------------------------------------#

echo "$loci_main_branch" >&3
exit 1 # branch was updated/created
