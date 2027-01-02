# Local workflow

## Hooks

Install [pre-commit](https://pre-commit.com) (`uv tool install pre-commit` or `pipx install pre-commit`), then turn the
hooks on once per clone:

```bash
pre-commit install && pre-commit install --hook-type pre-push
```

The pre-push hook runs `tools/verify.sh`. That is the main gate: most pushes create no pipeline, and `main` has no
branch protection. If it reports a Node version as `NOT RUN`, that version is untested until you install it, for
example with `brew install node@24`.

**Commit in a command of its own.** A hook that fixes a file stops the commit. In a chain such as
`git commit && git merge … && git branch -d …` that has already cost a branch. Afterwards, check with
`git show --stat HEAD` that your files are in.

## Secret scanning

The pre-commit hook runs [gitleaks](https://github.com/gitleaks/gitleaks) over your staged changes. It is the project's
only secret scanner. When it finds something, it refuses the commit and hides the value in its output.

**If it is a real secret,** unstage it and move it into `.env`, which git ignores. Replace the secret if it has ever
left your machine.

**If it is a false alarm,** which the hostile test data makes likely, add a narrow entry to `.gitleaks.toml`:

- limit it with `targetRules` to the one rule that fired, and with `paths` to the exact files;
- if a file could hold other strings, also add a `regexes` match on the exact value, with `condition = "AND"`;
- say in a comment why the value is safe.

Do not allow a whole path or the whole repository, turn off a rule, or skip the hook with `--no-verify` or
`SKIP=gitleaks`. To scan the whole tree, run `gitleaks dir .`; `pre-commit run gitleaks --all-files` looks only at what
is staged.

## Branches and backups

Finish a change, merge it to `main` and delete its branch. `git branch --no-merged main` should list only work in
progress.

`./tools/backup.sh` writes a checked copy of the git history, and of the clone's `.fp/` folder if there is one, to a
folder on the same disk. Its header says what that does and does not protect against.
