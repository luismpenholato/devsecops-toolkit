# Set up the GitHub repository

The toolkit is designed to live on **your** GitHub account. Visibility (`public` / `private`) is **your** decision.

Replace placeholders before running commands:

- `OWNER` — your GitHub username or org
- `REPO` — usually `devsecops-toolkit`

## 1. Create the repository

```bash
# Example using GitHub CLI (visibility is explicit)
gh repo create OWNER/REPO --public --description "Defensive DevSecOps CLI toolkit"
# or: gh repo create OWNER/REPO --private ...
```

## 2. Configure remote and first push

```bash
cd /path/to/devsecops-toolkit
git remote add origin https://github.com/OWNER/REPO.git
git branch -M main
git push -u origin main
```

## 3. Protect `main` (PR-only)

Require pull requests; do not allow direct pushes to `main`.

```bash
gh api -X PUT repos/OWNER/REPO/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  --input - <<'EOF'
{
  "required_status_checks": null,
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 0
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF
```

## 4. Publish a version tag

After testing the release commit, use the version from `pyproject.toml`. For version `0.2.0`, the commands are:

```bash
git tag v0.2.0
git push origin v0.2.0
gh release create v0.2.0 --verify-tag --title "v0.2.0" --generate-notes
```

Set the toolkit revision in each consumer workflow or pipeline to the published tag or its commit SHA.
