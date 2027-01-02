# linklint

Offline-first URL inspector: a deterministic, explainable verdict on whether a URL is deceptive.

Verify: `tools/verify.sh`
Gate: local
Deploy: none (a merge releases nothing; pushing a tag publishes to npm)

Issues: [GitLab Issues](https://gitlab.com/bart-turczynski/linklint/-/work_items). fp: read-only archive; moved issues carry their fp ID.

## Traps

- `tools/verify.sh` exits 0 even when it finds only one of the two Node majors. Read its last lines:
  `NOT RUN` means that major is untested.
- The gate has to work offline and give the same answer for the same files. Keep network calls out of
  `tools/verify.sh` and `pnpm check`.
- A new `tldts` or `tr46` version can change linklint's answers. Follow [docs/data-pins.md](docs/data-pins.md).
- After any dependency change run `pnpm audit:deps`. It needs the network, so the gate leaves it out.
- Scratch work goes in `_scratch/`, which git ignores.

## Where to look

- Hooks, secret scanning and branches: [docs/local-workflow.md](docs/local-workflow.md)
- Releases: [docs/releasing.md](docs/releasing.md)
- Claims in prose ("never", "always"), and decision records: [docs/guarantees.md](docs/guarantees.md)
- Online work, and what is parked: [docs/online-roadmap.md](docs/online-roadmap.md)
