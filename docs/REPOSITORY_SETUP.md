# Repository setup

The script `scripts/configure-github.sh` configures GitHub repository
settings. It starts in dry-run mode. Review its output before you run:

```sh
scripts/configure-github.sh
```

Apply the changes only after review:

```sh
scripts/configure-github.sh --apply
```

The script uses `gh`, `git`, and `jq`. It reads the repository owner,
name, and default branch from the Git remote and GitHub. It does not
commit, push, or deploy.

## Settings it changes

- Repository description, homepage, topics, and feature switches.
- Squash-only merges, auto-merge, and branch deletion after merge.
- Vulnerability alerts, secret scanning, push protection, and private
  vulnerability reporting; Dependabot security updates are disabled.
- Labels for common issue and pull request types.
- A default-branch ruleset with pull requests, CI checks, linear history,
  no force pushes or deletion, and resolved review conversations.

Some security settings depend on the repository type and GitHub plan.
The script prints a warning if GitHub rejects one of those settings.
It reads required CI status names from `.github/workflows/ci.yml`.

## Manual steps

1. Export `docs/assets/social-preview.svg` as a 1280 by 640 PNG. Upload
   the PNG in the repository settings under Social preview.
2. Pin the repository in the owner's GitHub profile.
3. Enable useful Discussions categories in the repository settings.
4. Replace the enforcement contact placeholder in `CODE_OF_CONDUCT.md`.
5. Add a private security contact in `SECURITY.md` if private reporting
   is not available for the repository.
6. Review the production security and branch rules before applying them.
