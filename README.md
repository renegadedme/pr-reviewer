# PR Security Reviewer

PR Security Reviewer scans changed Dockerfiles and Kubernetes YAML files on pull requests, explains risky patterns in plain English, and posts review feedback directly on the PR.

It is designed to work in a real developer workflow:

- runs in GitHub Actions on every pull request
- scans only changed Dockerfiles and Kubernetes manifests
- posts inline PR review comments when a finding can be anchored to the diff
- posts a summary comment with all findings and remediation guidance
- fails CI on high-severity findings
- uses a deterministic rules engine first, with optional OpenAI or Ollama explanations on top

## Why this project is useful

This repo shows a workflow-integrated security tool rather than just another CLI demo. The action is reusable in other repositories, but the repo also demonstrates the end-to-end setup locally and in GitHub Actions.

## What it checks

### Dockerfiles

- `latest` or unpinned base images
- missing `USER`
- running as `root`
- `ADD` instead of `COPY`
- likely secrets in `ENV` or `ARG`
- unsafe package install patterns
- remote scripts piped into a shell

### Kubernetes

- `latest` or unpinned container images
- privileged containers
- `allowPrivilegeEscalation: true`
- missing `runAsNonRoot`
- missing `readOnlyRootFilesystem`
- risky Linux capabilities
- `hostNetwork`, `hostPID`, `hostIPC`
- `hostPath` volumes
- missing CPU or memory limits
- wildcard RBAC permissions

## How it works

The workflow runs on `pull_request_target` so it can write PR comments and use repository secrets. It does not check out or execute pull request code. Instead, it reads PR metadata and changed file contents through the GitHub API, analyzes the changed files, and then posts review feedback back to GitHub.

That approach keeps the workflow useful on PRs from forks without evaluating untrusted code inside the action itself.

## Quick start

Install the package locally:

```bash
python3 -m pip install -e .[openai]
```

Run against a sample event:

```bash
export GITHUB_TOKEN=your_github_token
export OPENAI_API_KEY=your_openai_key
python3 -m pr_reviewer \
  --event-path fixtures/pull_request_event.json \
  --repo acme/example \
  --provider openai
```

If you want a local-model fallback:

```bash
python3 -m pr_reviewer \
  --event-path fixtures/pull_request_event.json \
  --repo acme/example \
  --provider ollama \
  --ollama-model llama3.1
```

## Marketplace-ready action

This repository is structured to be publishable in GitHub Marketplace. GitHub's action publishing docs require the published repository to stay focused on the action itself and not ship workflow files on the published branch, so the example workflow for consumers lives under `examples/` instead of `.github/workflows/`.

## Reusable GitHub Action

```yaml
name: PR security review

on:
  pull_request_target:
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: renegadedme/pr-reviewer@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          ai-provider: openai
          openai-api-key: ${{ secrets.OPENAI_API_KEY }}
```

The same example is included in [`examples/pr-review.yml`](examples/pr-review.yml).

## Publishing checklist

1. Push the Marketplace-ready branch to `main`.
2. Create a release such as `v1.0.0`.
3. Publish the action from the release flow in GitHub.
4. Accept the GitHub Marketplace Developer Agreement if GitHub prompts for it.
5. Add Marketplace categories and final listing copy in the GitHub UI.

## Comment strategy

- Inline review comments are posted when a finding maps to a changed line in the PR diff.
- File-level review comments are used when a finding applies to the file but not a specific added line.
- A summary issue comment is created or updated on the PR with the full findings list.

## AI providers

### OpenAI

OpenAI is the primary provider. When `OPENAI_API_KEY` is available, the reviewer asks the model to turn each finding into a short explanation plus a diff-style fix suggestion.

### Ollama

If OpenAI is not configured, you can switch to Ollama by setting the provider and model. The fallback uses the local HTTP API and returns the same explanation shape.

### Rule-only mode

If neither provider is available, the reviewer still runs, posts rule-based comments, and fails the job on high-severity findings.

## Local development

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Project layout

```text
pr_reviewer/
  analyzers/
  ai.py
  cli.py
  github_api.py
  models.py
  patches.py
  review.py
fixtures/
samples/
tests/
action.yml
examples/
```

## Notes

- The workflow intentionally avoids checking out the PR head commit.
- High-severity findings cause a failing exit code even when comment posting succeeds.
- AI enrichment is best-effort. Security findings still appear without it.
- The recommended Marketplace reference is a major tag such as `v1`.

## References

- [OpenAI Responses API](https://platform.openai.com/docs/guides/responses-vs-chat-completions)
- [GitHub pull request review comments API](https://docs.github.com/en/rest/pulls/comments)
- [GitHub automatic token authentication](https://docs.github.com/actions/security-guides/automatic-token-authentication)
