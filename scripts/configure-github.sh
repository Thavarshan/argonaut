#!/usr/bin/env bash
# Configure repository settings after reviewing the dry-run output.
set -euo pipefail

apply=false

if [[ $# -gt 1 ]]; then
  printf '%s\n' "Use only one option: --apply or --help." >&2
  exit 2
fi

if [[ "${1:-}" == "--apply" ]]; then
  apply=true
elif [[ "${1:-}" == "--help" ]]; then
  printf '%s\n' "Usage: scripts/configure-github.sh [--apply]"
  printf '%s\n' "The default mode prints changes without applying them."
  exit 0
elif [[ $# -gt 0 ]]; then
  printf '%s\n' "Use --apply or --help." >&2
  exit 2
fi

for tool in gh git jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Required tool is missing: %s\n' "$tool" >&2
    exit 1
  fi
done

remote="$(git remote get-url origin)"
case "$remote" in
  https://github.com/*)
    repository="${remote#https://github.com/}"
    ;;
  git@github.com:*)
    repository="${remote#git@github.com:}"
    ;;
  *)
    printf '%s\n' "The origin remote is not a GitHub URL." >&2
    exit 1
    ;;
esac
repository="${repository%.git}"

if ! gh auth status >/dev/null 2>&1; then
  printf '%s\n' "Authenticate with gh before you apply settings." >&2
  exit 1
fi

default_branch="$(
  gh repo view "$repository" --json defaultBranchRef \
    --jq '.defaultBranchRef.name'
)"

DESCRIPTION='Argonaut is a small Rust HTTP service. It hashes passwords and '
DESCRIPTION+='verifies passwords with Argon2id. It runs on Google Cloud Run. '
DESCRIPTION+='A Cloudflare Worker (auth service) calls Argonaut because '
DESCRIPTION+='Argon2id costs more CPU time than the Worker limit of 10 ms.'
HOMEPAGE="https://github.com/$repository"

run_change() {
  local label="$1"
  shift

  printf 'Plan: %s\n' "$label"
  if "$apply"; then
    "$@"
  else
    printf '  '
    printf '%q ' "$@"
    printf '\n'
  fi
}

optional_change() {
  local label="$1"
  shift

  printf 'Plan: %s\n' "$label"
  if "$apply"; then
    if ! "$@"; then
      printf 'WARNING: GitHub did not allow this setting: %s\n' "$label"
    fi
  else
    printf '  '
    printf '%q ' "$@"
    printf '\n'
  fi
}

run_change "Set repository metadata and merge settings" \
  gh api "repos/$repository" --method PATCH \
  -f "description=$DESCRIPTION" \
  -f "homepage=$HOMEPAGE" \
  -F has_issues=true \
  -F has_discussions=true \
  -F has_wiki=false \
  -F has_projects=false \
  -F delete_branch_on_merge=true \
  -F allow_squash_merge=true \
  -F allow_merge_commit=false \
  -F allow_rebase_merge=false \
  -F allow_auto_merge=true

run_change "Set repository topics" \
  gh api "repos/$repository/topics" --method PUT \
  -f "names[]=rust" \
  -f "names[]=argon2" \
  -f "names[]=argon2id" \
  -f "names[]=password-hashing" \
  -f "names[]=axum" \
  -f "names[]=cloud-run" \
  -f "names[]=cloudflare-workers" \
  -f "names[]=microservice"

optional_change "Enable vulnerability alerts" \
  gh api "repos/$repository/vulnerability-alerts" --method PUT
optional_change "Disable Dependabot security updates" \
  gh api "repos/$repository/automated-security-fixes" --method DELETE
optional_change "Enable secret scanning and push protection" \
  gh api "repos/$repository" --method PATCH \
  -F "security_and_analysis[secret_scanning][status]=enabled" \
  -F "security_and_analysis[secret_scanning_push_protection][status]=enabled"
optional_change "Enable private vulnerability reporting" \
  gh api "repos/$repository/private-vulnerability-reporting" --method PUT

labels=(
  "bug|d73a4a|A reproducible defect."
  "enhancement|a2eeef|A proposed improvement."
  "documentation|0075ca|A documentation change."
  "security|b60205|A security-related change."
  "dependencies|0366d6|A dependency update."
  "good first issue|7057ff|A small task for a new contributor."
  "help wanted|008672|Extra help is welcome."
  "question|d876e3|A question about use or behaviour."
  "breaking change|b60205|A change that breaks compatibility."
)

for item in "${labels[@]}"; do
  IFS='|' read -r name colour description <<< "$item"
  run_change "Create or update label: $name" \
    gh label create "$name" \
    --color "$colour" \
    --description "$description" \
    --force \
    --repo "$repository"
done

job_names="$(
  awk '
    /^jobs:/ { in_jobs = 1; next }
    in_jobs && /^[^ ]/ { exit }
    in_jobs && /^    name: / {
      sub(/^    name: /, "")
      print
    }
  ' .github/workflows/ci.yml
)"
if [[ -z "$job_names" ]]; then
  printf '%s\n' "Could not read CI job names from the workflow." >&2
  exit 1
fi

checks_json="$(
  printf '%s\n' "$job_names" |
    jq -Rsc 'split("\n") | map(select(length > 0) | {context: .})'
)"
ruleset_json="$(
  jq -n \
    --arg branch "$default_branch" \
    --argjson checks "$checks_json" \
    '{
      name: "Argonaut default branch",
      target: "branch",
      source: $branch,
      enforcement: "active",
      conditions: {
        ref_name: {
          include: ["~DEFAULT_BRANCH"],
          exclude: []
        }
      },
      rules: [
        {
          type: "pull_request",
          parameters: {
            allowed_merge_methods: ["squash"],
            dismiss_stale_reviews_on_push: true,
            require_code_owner_review: false,
            require_last_push_approval: false,
            required_approving_review_count: 0
          }
        },
        {
          type: "required_status_checks",
          parameters: {
            strict_required_status_checks_policy: true,
            required_status_checks: $checks
          }
        },
        {type: "required_linear_history"},
        {type: "non_fast_forward"},
        {type: "deletion"},
        {type: "required_review_thread_resolution"}
      ]
    }'
)"
if ! rulesets="$(
  gh api "repos/$repository/rulesets" \
    --paginate \
    --jq '.[] | select(.name == "Argonaut default branch") | .id'
)"; then
  printf '%s\n' "Could not read repository rulesets." >&2
  exit 1
fi
ruleset_id="${rulesets%%$'\n'*}"

if [[ -n "$ruleset_id" ]]; then
  ruleset_method=PUT
  ruleset_path="repos/$repository/rulesets/$ruleset_id"
else
  ruleset_method=POST
  ruleset_path="repos/$repository/rulesets"
fi

printf '%s\n' "Plan: Apply default-branch protection ruleset"
printf '  Default branch: %s\n' "$default_branch"
printf '  Required CI jobs: %s\n' "${job_names//$'\n'/, }"
if "$apply"; then
  printf '%s' "$ruleset_json" |
    gh api "$ruleset_path" --method "$ruleset_method" --input -
fi

if ! "$apply"; then
  printf '%s\n' "Dry run only. Pass --apply to make these changes."
fi
