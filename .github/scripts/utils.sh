#!/usr/bin/env bash
# Shared functionality for mirror PR operations. Source this file, don't execute it.
#
# Requires env: UPSTREAM_REPO, GITHUB_REPOSITORY, GH_TOKEN

# upsert_mirror_pr <pr_branch> <target_base> <upstream_pr_number>
#
# Checks if a mirror PR already exists for the given branch+base.
# If not, fetches upstream PR metadata and creates the mirror PR.
upsert_mirror_pr() {
  local pr_branch="$1" target_base="$2" num="$3"

  local existing
  existing=$(gh pr list --repo "$GITHUB_REPOSITORY" --state open \
    --head "$pr_branch" --base "$target_base" \
    --json number --jq '.[0].number // empty' 2>/dev/null || true)

  if [ -n "${existing}" ]; then
    echo "Mirrored PR #${existing} already exists. Branch updated."
    return 0
  fi

  if [ -n "${UPSTREAM_GERRIT_URL:-}" ]; then
    upsert_mirror_pr_gerrit "$@"
    return
  fi

  # Fetch upstream PR metadata
  local pr_data title body
  pr_data=$(gh api "repos/${UPSTREAM_REPO}/pulls/${num}" 2>/dev/null || echo '{}')
  title=$(jq -r '.title // "Unknown"' <<<"$pr_data")
  body=$(jq -r '.body // ""' <<<"$pr_data")

  echo "Creating mirrored PR targeting ${target_base}."
  local PR_BODY
  PR_BODY=$(printf '> [!NOTE]\n> Source pull request: [%s#%s](https://redirect.github.com/%s/pull/%s)\n<!-- loci-source-pr: %s/pull/%s -->\n\n%s' \
    "$UPSTREAM_REPO" "$num" "$UPSTREAM_REPO" "$num" "$UPSTREAM_REPO" "$num" "$body")

  gh pr create --repo "$GITHUB_REPOSITORY" \
    --head "${pr_branch}" \
    --base "$target_base" \
    --title "UPSTREAM PR #${num}: ${title}" \
    --body "$PR_BODY"
}

upsert_mirror_pr_gerrit() {
  local pr_branch="$1" target_base="$2" num="$3"
  local project url change subject body
  project="$(gerrit_project)"
  url="${UPSTREAM_GERRIT_URL}/c/${project}/+/${num}"
  change=$(gerrit_api "changes/${project//\//%2F}~${num}?o=CURRENT_REVISION&o=CURRENT_COMMIT" || echo '{}')
  subject=$(jq -r '.subject // "Unknown"' <<<"$change")
  body=$(jq -r '.revisions[.current_revision].commit.message // "" | split("\n")[1:] | join("\n")' <<<"$change")

  echo "Creating mirrored PR targeting ${target_base}."
  # Not loci-source-pr: notify-insightful-prs.sh would comment on the GitHub PR with this number.
  gh pr create --repo "$GITHUB_REPOSITORY" \
    --head "${pr_branch}" \
    --base "$target_base" \
    --title "UPSTREAM CHANGE ${num}: ${subject}" \
    --body "$(printf '> [!NOTE]\n> Source change: [%s](%s)\n<!-- loci-source-gerrit: %s -->\n%s' "${project}~${num}" "$url" "${url#https://}" "$body")"
}

# Files copied from overlay into every loci/pr-* and loci/main-* branch (skipped when overlay lacks them).
LOCI_OVERLAY_FILES=(.loci/contract.yaml)

# overlay_pr_commit <commit>
#
# Prints the commit to push as a loci/pr-* branch for upstream head <commit>: one commit on top
# of it that adds LOCI_OVERLAY_FILES from refs/remotes/origin/overlay and, with MANUAL_ONLY=true,
# keeps only loci-analysis.yml in .github/workflows/ (so pushes and mirror PRs never start upstream
# CI). Prints <commit> itself when nothing changes. Built sources are untouched.
#
# Uses a private index, so the worktree and checked-out branch are untouched. Identity and dates
# are fixed (dates taken from <commit>), so the same inputs always give the same SHA and callers
# can tell whether a pushed branch is up to date.
overlay_pr_commit() {
  local commit="$1" index tree path entry mode blob date
  index="$(git rev-parse --git-dir)/loci-overlay-index"
  rm -f "$index"
  GIT_INDEX_FILE="$index" git read-tree "$commit"

  if [ "${MANUAL_ONLY:-}" = "true" ]; then
    GIT_INDEX_FILE="$index" git ls-files -z -- .github/workflows |
      { grep -zvxF .github/workflows/loci-analysis.yml || true; } |
      GIT_INDEX_FILE="$index" git update-index -z --force-remove --stdin
  fi

  for path in "${LOCI_OVERLAY_FILES[@]}"; do
    # "<mode> blob <sha>\t<path>"
    entry=$(git ls-tree refs/remotes/origin/overlay -- "$path" 2>/dev/null || true)
    [ -n "$entry" ] || continue
    read -r mode _ blob _ <<<"$entry"
    GIT_INDEX_FILE="$index" git update-index --add --cacheinfo "${mode},${blob},${path}"
  done

  tree=$(GIT_INDEX_FILE="$index" git write-tree)
  rm -f "$index"

  if [ "$tree" = "$(git rev-parse "${commit}^{tree}")" ]; then
    git rev-parse "${commit}^{commit}"
    return
  fi

  date=$(git log -1 --format=%cI "$commit")
  GIT_AUTHOR_NAME="LOCI overlay" GIT_AUTHOR_EMAIL="loci-overlay@users.noreply.github.com" \
  GIT_COMMITTER_NAME="LOCI overlay" GIT_COMMITTER_EMAIL="loci-overlay@users.noreply.github.com" \
  GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date" \
    git commit-tree "$tree" -p "$commit" -m "Add LOCI overlay files"
}

# wait_for_base_analysis <loci_main_branch>
#
# Waits for the LOCI Analysis run on the branch's current head to finish successfully.
# If no run appears within 3 minutes (e.g. the branch was pushed while Actions was off),
# starts one via workflow_dispatch. Fails on an unsuccessful run or after
# LOCI_BASE_WAIT_MINUTES (default 180).
wait_for_base_analysis() {
  local branch="$1" sha run status conclusion url
  local timeout_min="${LOCI_BASE_WAIT_MINUTES:-180}"
  local deadline=$((SECONDS + timeout_min * 60)) dispatch_after=$((SECONDS + 180)) dispatched=0 last=""

  sha=$(git ls-remote --heads origin "refs/heads/${branch}" | cut -f1)
  if [ -z "$sha" ]; then
    echo "::error::${branch} not found on origin"
    return 1
  fi

  while :; do
    run=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow loci-analysis.yml \
            --branch "$branch" --commit "$sha" --limit 1 \
            --json status,conclusion,url --jq '.[0] // empty' 2>/dev/null || true)

    if [ -n "$run" ]; then
      status=$(jq -r .status <<<"$run")
      conclusion=$(jq -r .conclusion <<<"$run")
      url=$(jq -r .url <<<"$run")
      if [ "$status" = "completed" ]; then
        if [ "$conclusion" = "success" ]; then
          echo "Base analysis for ${branch} succeeded: ${url}"
          return 0
        fi
        echo "::error::Base analysis for ${branch} ended with '${conclusion}': ${url}. Re-run it, then re-run this sync."
        return 1
      fi
      [ "$status" = "$last" ] || echo "Base analysis for ${branch} is ${status}: ${url}"
      last="$status"
    elif [ "$dispatched" -eq 0 ] && [ "$SECONDS" -ge "$dispatch_after" ]; then
      echo "No LOCI Analysis run for ${branch}@${sha:0:7}. Starting one."
      gh workflow run loci-analysis.yml --repo "$GITHUB_REPOSITORY" --ref "$branch"
      dispatched=1
    fi

    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "::error::Timed out after ${timeout_min} min waiting for the base analysis of ${branch}"
      return 1
    fi
    sleep 30
  done
}

gerrit_project() {
  echo "${UPSTREAM_GERRIT_PROJECT:-$UPSTREAM_REPO}"
}

# Gerrit prefixes its JSON with a )]}' line.
gerrit_api() {
  curl -fsS --retry 3 "${UPSTREAM_GERRIT_URL}/$1" | tail -c +6
}
