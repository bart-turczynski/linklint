# Releasing to npm

GitLab CI publishes when a tag is pushed. Nobody publishes by hand, except the first version of a new package. The
reasons stand beside the `publish` job in [`.gitlab-ci.yml`](../.gitlab-ci.yml).

## A release

1. Run `pnpm data:upstream-check` and `pnpm audit:deps`. Both need the network, so the gate leaves them out.
2. Set the same new version in all four `packages/*/package.json` files and add the `CHANGELOG.md` entry, in one merge
   request.
3. After the merge, tag that commit on `main` as `v<version>` and push the tag.
4. Read the `publish` job's log and look at the package on npm. The job skips a scoped package (`@linklint/…`)
   that npm doesn't know yet, and names it in the log.

If a job fails, look at its `failure_reason` first. `ci_quota_exceeded` means it did not start, because the GitLab
minutes ran out.

## The first version of a new package

npm can only trust a pipeline for a package that exists. So the maintainer publishes the first version by hand, and
then adds a trusted publisher on npmjs.com (package → Settings → Trusted Publisher). Both need the maintainer's
passkey. A scoped name also needs its npm organization first. Use a version that CI won't
publish later: publishing the same version twice fails the job.

| Field | Value |
|---|---|
| Publisher | GitLab CI/CD |
| Namespace | `bart-turczynski` |
| Project name | `linklint` |
| Top-level CI file path | `.gitlab-ci.yml` |
| Environment name | leave empty: the job declares none |
| Allowed actions | **Allow `npm publish`** |

npm does not let you edit this record. To change it, delete it and add a new one.

Leave *Publishing access* on "Require two-factor authentication and disallow bypass 2fa tokens". Trusted publishing
works with it, so loosening it gains nothing.
