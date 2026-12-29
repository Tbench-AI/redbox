# ciguard

Static policy checker for GitHub Actions / CI workflow YAML definitions.

## Bugs to Fix
1. `audit_workflow_yaml(yaml_text)` must flag workflows that combine `pull_request_target` with an untrusted `github.event.pull_request.head` checkout.
2. Flag direct `${{ secrets.* }}` exfiltration into `curl`/`wget`/`nc` commands.
3. Flag untrusted `${{ github.event.issue.title }}` / `pull_request.title` / `comment.body` script interpolation.
4. Return an empty list for clean, pinned `push`/`pull_request` workflows.
