<!--
Thanks for contributing! Please read CONTRIBUTING.md before opening the pull request.
The title becomes the squash-merge commit message: use Conventional Commits, e.g. "fix(keyvault): ...".
-->

## Description

<!-- What does this change and why? Link the issue it resolves. -->

Fixes #

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change (configuration, behaviour or what is written to Key Vault changes incompatibly)
- [ ] Documentation
- [ ] Dependencies, CI or build

## How was this tested?

<!-- Unit tests, e2e/run.sh, a deployment against the Let's Encrypt staging CA, ... -->

## Checklist

- [ ] `go test -race ./...`, `go vet ./...`, `gofmt -l .` and `golangci-lint run` pass locally
- [ ] `e2e/run.sh` passes (for changes to the renewal flow, ACME, Key Vault or the image)
- [ ] Tests cover the change
- [ ] README updated (configuration table, troubleshooting) where needed
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]` for user-visible changes
- [ ] No secrets, keys or certificates are logged or committed
