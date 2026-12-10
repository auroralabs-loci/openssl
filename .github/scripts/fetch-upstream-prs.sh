#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(dirname "$0")"
source "$SCRIPT_DIR/utils.sh"

# Fetches and processes upstream PRs, outputting selected PRs to /tmp/pulls.ndjson
#
# Required environment variables:
#   UPSTREAM_REPO         - upstream repo (e.g., "openssl/openssl")
#   UPSTREAM_DEFAULT      - upstream default branch name
#   GH_TOKEN              - GitHub token for API calls
#   GITHUB_ACTOR          - actor for git config
#   GITHUB_OUTPUT         - path to output file
#
# Optional environment variables (for scheduled mode):
#   UPSTREAM_PR_LOOKBACK_DAYS - how far back to look for PRs
#   MAX_UPSTREAM_PRS          - max PRs to process
#
# Optional environment variables (for manual mode):
#   PR_URL                - PR URL(s) to mirror, separated by spaces or commas
#   BASE_SHA              - upstream main commit SHA to use as base (overrides merge-base; single PR only)
#   MANUAL_ONLY           - "true": refuse discovery mode, and compare each PR against loci/main-<its merge-base>
#                           (as if BASE_SHA were its own merge-base) instead of main

if [ "${MANUAL_ONLY:-}" = "true" ] && [ -z "${PR_URL:-}" ] && [ -z "${BASE_SHA:-}" ]; then
  echo "::error::MANUAL_ONLY is set: provide pr_url (and/or base_sha). Discovery of upstream PRs is disabled."
  exit 1
fi

git remote add upstream "https://github.com/${UPSTREAM_REPO}.git" 2>/dev/null || true
git fetch upstream "${UPSTREAM_DEFAULT}:refs/remotes/upstream/${UPSTREAM_DEFAULT}"
git fetch origin overlay:refs/remotes/origin/overlay || true

git config user.name "${GITHUB_ACTOR}"
git config user.email "${GITHUB_ACTOR}@users.noreply.github.com"

# If BASE_SHA is provided without PR_URL, just create the loci/main branch and exit
if [ -n "${BASE_SHA:-}" ] && [ -z "${PR_URL:-}" ]; then
  echo "Base SHA mode: creating loci/main branch for ${BASE_SHA}"
  if loci_main_branch=$(bash "$SCRIPT_DIR/sync-loci-main.sh" "$BASE_SHA"); then
    echo "Branch ${loci_main_branch} already exists and is up-to-date."
  else
    echo "Created/updated ${loci_main_branch}."
  fi
  echo "prs_to_sync=no" >> "$GITHUB_OUTPUT"
  exit 0
fi

> /tmp/pulls.ndjson
selected_pulls_count=0
new_bases=" "
manual_mode=0
max_pulls="${MAX_UPSTREAM_PRS:-2}"

if [ -n "${PR_URL:-}" ]; then
  manual_mode=1
  read -r -a pr_urls <<<"${PR_URL//,/ }"
  echo "Manual mode: processing ${#pr_urls[@]} PR URL(s): ${pr_urls[*]}"

  if [ "${#pr_urls[@]}" -gt 1 ] && [ -n "${BASE_SHA:-}" ]; then
    echo "::error::base_sha applies to a single PR; leave it empty when passing several PR URLs"
    exit 1
  fi

  manual_pr_nums=()
  for url in "${pr_urls[@]}"; do
    if [[ ! "$url" =~ ^https://github.com/([^/]+/[^/]+)/pull/([0-9]+)/?$ ]]; then
      echo "::error::Invalid PR URL format (${url}). Expected: https://github.com/owner/repo/pull/123"
      exit 1
    fi
    if [ "${BASH_REMATCH[1]}" != "$UPSTREAM_REPO" ]; then
      echo "::error::PR repo (${BASH_REMATCH[1]}) does not match UPSTREAM_REPO (${UPSTREAM_REPO})"
      exit 1
    fi
    manual_pr_nums+=("${BASH_REMATCH[2]}")
  done

  pulls=$(for n in "${manual_pr_nums[@]}"; do gh api "repos/${UPSTREAM_REPO}/pulls/${n}"; done | jq -s '.')
else
  lookback_days="${UPSTREAM_PR_LOOKBACK_DAYS:-7}"
  cutoff=$(date -u -d "${lookback_days} days ago" +%Y-%m-%dT%H:%M:%SZ)
  per_page=20
  page=1

  # GitHub delays scheduled runs, so a :30 cron can land in the next hour and sync twice in it.
  today=$(date -u +%Y-%m-%d)
  opened_today=$(gh pr list -R "$GITHUB_REPOSITORY" --state all --search "created:>=${today}" --limit 200 --json number --jq length)
  pending_count=$(git ls-remote --heads origin 'refs/heads/loci/pending-pr-*' | wc -l)
  max_pulls=$((max_pulls - opened_today - pending_count))
  [ "$max_pulls" -ge 0 ] || max_pulls=0
  echo "Daily quota: ${MAX_UPSTREAM_PRS:-2}, already used today: ${opened_today} opened + ${pending_count} pending."

  echo "Searching for ${max_pulls} valid pull requests targeting ${UPSTREAM_DEFAULT}, updated since ${cutoff}."
fi

while true; do
  if [ "$manual_mode" -eq 0 ]; then
    pulls=$(gh api "repos/${UPSTREAM_REPO}/pulls?state=open&base=${UPSTREAM_DEFAULT}&sort=updated&direction=desc&per_page=${per_page}&page=${page}" 2>/dev/null || echo "[]")
    page_pulls_count=$(echo "$pulls" | jq 'length')

    if [ "$page_pulls_count" -eq 0 ]; then
      echo "Pull requests exhausted on page ${page}. Stopping."
      break
    fi
    echo "Processing page ${page} (${page_pulls_count} pull requests)"
  fi

  while read -r pr; do
    if [ "$manual_mode" -eq 0 ] && [ "$selected_pulls_count" -ge "$max_pulls" ]; then
      echo "Quota of ${max_pulls} reached, stopping."
      break 2
    fi

    pull_num=$(jq -r '.number' <<<"$pr")
    pull_head_sha=$(jq -r '.head.sha' <<<"$pr")
    pull_head_ref=$(jq -r '.head.ref' <<<"$pr")

    is_draft=$(jq -r '.draft' <<<"$pr")
    if [ "$is_draft" = "true" ]; then
      if [ "$manual_mode" -eq 1 ]; then
        echo "::notice::PR #${pull_num} is a draft PR. Proceeding anyway (manual mode)."
      else
        echo "  PR #${pull_num}: is a draft. Skipping."
        continue
      fi
    fi

    # Skip cutoff check in manual mode
    if [ "$manual_mode" -eq 0 ]; then
      updated_at=$(jq -r '.updated_at' <<<"$pr")
      created_at=$(jq -r '.created_at' <<<"$pr")
      if [[ "$updated_at" < "$cutoff" && "$created_at" < "$cutoff" ]]; then
        continue
      fi
    fi

    # Sanitize branch name: replace / with -, truncate to 50 chars
    sanitized_branch=$(echo "${pull_head_ref}" | tr '/' '-' | cut -c1-50)
    loci_pr_branch="loci/pr-${pull_num}-${sanitized_branch}"

    # Fetch pull request head for merge-base computation
    git fetch upstream "refs/pull/${pull_num}/head:refs/remotes/upstream/pr/${pull_num}" 2>/dev/null || \
    git fetch upstream "${pull_head_sha}:refs/remotes/upstream/pr/${pull_num}" 2>/dev/null || true

    # Determine merge-base: use BASE_SHA if provided, otherwise compute it.
    # pr_base_sha set means "target loci/main-<merge-base>" (explicit BASE_SHA, or MANUAL_ONLY manual mode).
    pr_base_sha="${BASE_SHA:-}"
    if [ -n "$pr_base_sha" ]; then
      merge_base="$pr_base_sha"
      echo "  PR #${pull_num}: using provided BASE_SHA as merge-base: ${merge_base}"
    else
      merge_base=$(git merge-base "${pull_head_sha}" "refs/remotes/upstream/${UPSTREAM_DEFAULT}" 2>/dev/null || true)
      if [ -z "${merge_base}" ]; then
        echo "  PR #${pull_num}: could not compute merge-base. Skipping."
        if [ "$manual_mode" -eq 1 ]; then
          echo "::error::Could not compute merge-base for manually specified PR"
          exit 1
        fi
        continue
      fi
      echo "  PR #${pull_num}: computed merge-base: ${merge_base}"
      # Compare against the PR's own base, so PRs that conflict with today's main still run.
      if [ "$manual_mode" -eq 1 ] && [ "${MANUAL_ONLY:-}" = "true" ]; then
        pr_base_sha="$merge_base"
      fi
    fi

    short_merge_base="${merge_base:0:7}"

    # Create or update base branch if needed (must happen before conflict check when using loci base)
    if loci_main_branch=$(bash "$SCRIPT_DIR/sync-loci-main.sh" "$merge_base"); then
      case "$new_bases" in *" ${merge_base} "*) base_is_new=1 ;; *) base_is_new=0 ;; esac
    else
      new_bases="${new_bases}${merge_base} "
      base_is_new=1
    fi

    # Base analysis was only just triggered: a PR run now would fail with "version does not exist"
    if [ "$base_is_new" -eq 1 ]; then
      if [ "$manual_mode" -eq 0 ]; then
        pending_branch="loci/pending-pr-${pull_num}-${sanitized_branch}"
        echo "  PR #${pull_num}: ${loci_main_branch} just triggered to create/update. Pushing pending branch: ${pending_branch}."

        if git show-ref --verify --quiet "refs/remotes/upstream/pr/${pull_num}"; then
          git branch --no-track -f "${pending_branch}" "refs/remotes/upstream/pr/${pull_num}"
        else
          git fetch upstream "refs/pull/${pull_num}/head:refs/heads/${pending_branch}" || \
          git fetch upstream "${pull_head_sha}:refs/heads/${pending_branch}"
        fi

        git push origin "refs/heads/${pending_branch}:refs/heads/${pending_branch}" --force
        selected_pulls_count=$((selected_pulls_count + 1))
        echo "  PR #${pull_num}: added as pending (${selected_pulls_count})."
        continue
      else
        echo "  PR #${pull_num}: created/updated ${loci_main_branch}. Continuing with PR."
      fi
    fi

    # Check for merge conflicts - against loci/main-* when targeting it, otherwise upstream default
    if [ -n "$pr_base_sha" ]; then
      # sync-loci-main.sh creates a local branch only when it (re)builds it; an up-to-date one exists only on origin.
      if git show-ref --verify --quiet "refs/heads/${loci_main_branch}"; then
        conflict_target="refs/heads/${loci_main_branch}"
      else
        conflict_target="refs/remotes/origin/${loci_main_branch}"
      fi
      conflict_target_name="$loci_main_branch"
    else
      conflict_target="refs/remotes/upstream/${UPSTREAM_DEFAULT}"
      conflict_target_name="upstream ${UPSTREAM_DEFAULT}"
    fi

    # merge-tree exits 1 on conflicts; any other failure (e.g. a missing ref) is an error, not a conflict.
    merge_rc=0
    merge_out=$(git merge-tree --write-tree --merge-base "${merge_base}" "${pull_head_sha}" "${conflict_target}" 2>&1) || merge_rc=$?
    if [ "$merge_rc" -gt 1 ]; then
      echo "::error::PR #${pull_num}: could not check for conflicts with ${conflict_target_name}: ${merge_out}"
      exit 1
    fi
    if [ "$merge_rc" -eq 1 ]; then
      echo "  PR #${pull_num}: has conflicts with ${conflict_target_name}. Skipping."
      if [ "$manual_mode" -eq 1 ]; then
        echo "::error::PR has merge conflicts with ${conflict_target_name}"
        exit 1
      fi
      continue
    fi

    # process-prs.sh pushes overlay_pr_commit of the head, not the head itself
    origin_sha=$(git ls-remote --heads origin "refs/heads/${loci_pr_branch}" | cut -f1 || true)
    if [ -n "${origin_sha}" ] && [ "${origin_sha}" = "$(overlay_pr_commit "$pull_head_sha")" ]; then
      echo "  PR #${pull_num}: already up-to-date."
      # In manual mode, still add it (user explicitly requested); in scheduled mode, skip
      if [ "$manual_mode" -eq 0 ]; then
        echo "  Skipping."
        continue
      else
        echo "  Adding anyway (manual mode)."
      fi
    fi

    # Target loci/main-* when base_sha was provided or MANUAL_ONLY picked the PR's merge-base
    if [ -n "$pr_base_sha" ]; then
      use_loci_base=1
    else
      use_loci_base=0
    fi

    # Select pull request
    jq -c \
      --arg pull_number "$pull_num" \
      --arg pull_head_sha "$pull_head_sha" \
      --arg loci_pr_branch "$loci_pr_branch" \
      --arg short_merge_base "$short_merge_base" \
      --arg loci_main_branch "$loci_main_branch" \
      --argjson use_loci_base "$use_loci_base" \
      '{
        pull_number: $pull_number,
        title: .title,
        body: (.body // ""),
        pull_head_sha: $pull_head_sha,
        loci_pr_branch: $loci_pr_branch,
        short_merge_base: $short_merge_base,
        loci_main_branch: $loci_main_branch,
        use_loci_base: $use_loci_base
      }' <<<"$pr" >> /tmp/pulls.ndjson

    selected_pulls_count=$((selected_pulls_count + 1))
    echo "  PR #${pull_num}: added (${selected_pulls_count})."
  done < <(echo "$pulls" | jq -c '.[]' 2>/dev/null)

  # In manual mode all requested PRs were in the single batch above
  if [ "$manual_mode" -eq 1 ]; then
    break
  fi

  page=$((page + 1))
done

if [ "$selected_pulls_count" -eq 0 ]; then
  latest_upstream_sha=$(git rev-parse "refs/remotes/upstream/${UPSTREAM_DEFAULT}")
  echo "No PRs found. Syncing latest upstream ${UPSTREAM_DEFAULT} (${latest_upstream_sha})."
  if loci_main_branch=$(bash "$SCRIPT_DIR/sync-loci-main.sh" "$latest_upstream_sha"); then
    echo "${loci_main_branch} already up-to-date."
  else
    echo "Created/updated ${loci_main_branch}."
  fi
  echo "prs_to_sync=no" >> "$GITHUB_OUTPUT"
else
  echo "prs_to_sync=yes" >> "$GITHUB_OUTPUT"
  echo "Selected ${selected_pulls_count} upstream PRs to process"
fi