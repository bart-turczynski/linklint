# Updating `tldts` or `tr46`

`tldts` carries the Public Suffix List and `tr46` carries the UTS-46 tables. linklint computes its verdicts from
both, so even a patch release can change an answer. Treat an update as a data change.

Before you change a pin, run `pnpm data:upstream-check`. It shows whether a new
version is out and when that was published. It needs the network. Exit 1 means a pin has
moved; exit 2 means the check could not run, which is not a pass.

1. **Move the pin and its stamps together.** Update the dependency and `DATA_VERSIONS`
   (`packages/core/src/data/versions.ts`). For `tldts`, also update `PSL_PROVENANCE` (`psl-provenance.ts`, same
   folder): the version, the list date (the npm release date of the version you chose) and the retrieval date.
2. **See which answers moved.** Run `pnpm data:boundary --check` and read the whole list. Look hardest at
   `SECTION MOVES`: a rule that crosses between the ICANN and PRIVATE sections can change what a detector does
   without failing any conformance test.
3. **Accept the moves you want.** Run `pnpm data:boundary` and commit the new baseline in the same commit as the pin.
4. **Check conformance.** `pnpm check` runs the full upstream test lists. Each new difference is either a linklint bug
   or a justified exception, recorded in [architecture.md](architecture.md) §6.1 or §6.2 and in the test's own list.
   Do not add one without a reason.
5. **If `tr46` moved to a new Unicode version,** refresh `IdnaTestV2.txt` to match. See
   [the test data's README](../packages/core/test/data/README.md).
