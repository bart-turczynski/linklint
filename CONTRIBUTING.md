# Contributing

Thank you for helping. This project follows the [Code of Conduct](./CODE_OF_CONDUCT.md).

**Found a security problem?** Report it privately, as [SECURITY.md](./SECURITY.md) explains. A deceptive URL that
linklint didn't flag is not a security problem: open a normal issue.

**Sending a change.** You need Node 24 or later, pnpm and `jq`, and on Linux also `mksh`, a second shell that
the tests use. Without `jq`, some tests are skipped.

1. Fork [the project on GitLab](https://gitlab.com/bart-turczynski/linklint) and make a branch. The GitHub copy is
   read-only.
2. Run `pnpm install`.
3. Make one change, with a test for it. Code is in `packages/*/src`, tests are in `packages/*/test` and `tests/`, and
   scenarios are in `features/`.
4. Run `pnpm check`. It builds, checks types and runs the tests, and it must pass.
5. Open a merge request against `main` that says what changes and why.
