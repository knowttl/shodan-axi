Establishes `npm run check` as the single canonical full-suite command (`npm run check:offline`, plus `npm run test:artium` whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set), aliases `test:selective` directly to `npm run check`, keeps `prepack` on `npm run check:offline` so `npm pack` never blocks on a stale companion manifest in a fixture-enabled shell, and removes the hand-kept slice selector (`scripts/check-slice.ts`, `check:slice`, and `SHODAN_TEST_SLICE`/`ARTIUM_EXPECT_B1_1_READS` filtering in the Artium tests).

### Clean fix check
- **Root cause:** Hand-kept maps of which tests cover which files could not be kept complete in other axi repos; every review round found tests they skipped. A suite this short gains little from selection.
- **Right layer:** One script alias (`"test:selective": "npm run check"`); no selection code or hand-kept test-file maps.
- **Quick patch rejected:** A partial selector.

### Changes
- `package.json`: extracted `check:offline` (`npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test`), updated `check` to run `npm run check:offline` followed by `npm run test:artium` whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set, aliased `test:selective` directly to `npm run check`, pointed `prepack` at `npm run check:offline`, and removed `check:slice`.
- `scripts/check-slice.ts`: deleted the slice/path test-selection script.
- `tests/artium/artium.test.ts` and `tests/artium-cases.ts`: removed `SHODAN_TEST_SLICE` and `ARTIUM_EXPECT_B1_1_READS` selector filtering so `npm run test:artium` unconditionally runs all hosted Artium cases when a local Artium fixture is configured.
- `README.md`: replaced the `check:slice` contributor instruction with `npm ci` and `npm run check` (`npm run test:selective` as its alias), documenting that `npm run check` includes `npm run test:artium` when `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set.
- `.no-mistakes.yaml`: has no `commands.test` entry and was left unchanged.
- `.github/workflows/release-please.yml`: `workflow_dispatch`-only; no GitHub workflow runs the test suite on push to `main`.

### Verification
- **Host run command:** `npm run test:selective` (direct alias to `npm run check`)
- **Wall time:** `74.58s` (< 5 minutes)
- **1-minute load:** `3.60` before, `12.20` after
- **Exit code:** `0` (`tests 364`, `suites 6`, `pass 364`, `fail 0`)
- **Full-suite parity:** `npm run test:selective` calls `npm run check` directly, so both execute the exact same command chain: all 26 `tests/*.test.ts` files (`364` tests across `6` suites, matching `npm test`), plus both hosted Artium files (`tests/artium/artium.test.ts` and `tests/artium/artium-b5-2.test.ts`, `2` tests, matching `npm run test:artium`) whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set (`28` test files / `366` tests with a matching Artium fixture; `26` test files / `364` tests on a fresh offline checkout without Artium fixture env vars).
- **Package creation in a fixture-enabled shell:** `ARTIUM_FIXTURE_ROOT=/nonexistent npm pack --pack-destination <tmp>` ran `prepack` (`npm run check:offline`, `364` passing tests) and wrote `knowttl-shodan-axi-0.1.2.tgz` with exit code `0`, without invoking hosted fixture validation.
- **Offline failure propagation:** Temporarily adding a failing test (`tests/_verify-fail.test.ts`) caused `npm run test:selective` to fail (`tests 365`, `suites 6`, `pass 364`, `fail 1`) and exit with code `1`.
- **Hosted Artium invocation and failure propagation:** Running `ARTIUM_FIXTURE_ROOT=/nonexistent npm run test:selective` ran all 26 `tests/*.test.ts` files (`tests 364`, `pass 364`, `fail 0`) and then ran `npm run test:artium` across both `tests/artium/artium-b5-2.test.ts` and `tests/artium/artium.test.ts` (`tests 2`, `pass 0`, `fail 2`), exiting with code `1`.
- **Hosted Artium end-to-end run status (pending):** Running `tests/artium/artium.test.ts` and `tests/artium/artium-b5-2.test.ts` to completion against a matching Artium fixture is blocked on this host because `tests/artium-package-fixture.ts` requires a clean committed `artium-axi` checkout (`git status --porcelain === ''`) whose `tools/inventories/shodan-axi.json` pins the exact SHA-256 of this package's `package.json` (the host's `artium-axi` checkout pins an older `package.json` SHA-256 `9f13e6cb0daf522671ddf916ebcf7ee8c4e9b9f2af3a3bf7f0870364ae564ec9` and has no `dist/` build) plus a prebuilt `artium-test-node24` Docker image (absent on this host). Per `COMMISSIONING.md`, companion pin updates occur after package publication/approval, so end-to-end hosted Artium timing remains pending until a matching companion fixture is built.
