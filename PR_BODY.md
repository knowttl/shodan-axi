Establishes `npm run check` as the single canonical full-suite command (`npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test`, plus `npm run test:artium` whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set), aliases `test:selective` directly to `npm run check`, and removes the hand-kept slice selector (`scripts/check-slice.ts`, `check:slice`, and `SHODAN_TEST_SLICE`/`ARTIUM_EXPECT_B1_1_READS` filtering in the Artium tests).

### Clean fix check
- **Root cause:** Hand-kept maps of which tests cover which files could not be kept complete in other axi repos; every review round found tests they skipped. A suite this short gains little from selection.
- **Right layer:** One script alias (`"test:selective": "npm run check"`); no selection code or hand-kept test-file maps.
- **Quick patch rejected:** A partial selector.

### Changes
- `package.json`: updated `check` to run `npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test` followed by `npm run test:artium` whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set; set `test:selective` and `prepack` to `npm run check`; removed `check:slice`.
- `scripts/check-slice.ts`: deleted the slice/path test-selection script.
- `tests/artium/artium.test.ts` and `tests/artium-cases.ts`: removed `SHODAN_TEST_SLICE` and `ARTIUM_EXPECT_B1_1_READS` selector filtering so `npm run test:artium` unconditionally runs all hosted Artium cases when a local Artium fixture is configured.
- `README.md`: replaced the `check:slice` contributor instruction with `npm ci` and `npm run check` (`npm run test:selective` as its alias), documenting that `npm run check` includes `npm run test:artium` when `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set.
- `.no-mistakes.yaml`: has no `commands.test` entry and was left unchanged.
- `.github/workflows/release-please.yml`: `workflow_dispatch`-only; no GitHub workflow runs the test suite on push to `main`.

### Verification
- **Host run command:** `npm run test:selective` (calls `npm run check`)
- **Wall time:** `87.85s` (< 5 minutes)
- **1-minute load:** `10.69` before, `22.03` after
- **Exit code:** `0` (`tests 364`, `suites 6`, `pass 364`, `fail 0`)
- **Full-suite parity:** `npm run test:selective` and `npm run check` invoke the identical command chain: all 26 `tests/*.test.ts` files (`364` tests across `6` suites, matching `npm test`), plus both hosted Artium files (`tests/artium/artium.test.ts` and `tests/artium/artium-b5-2.test.ts`, `2` tests, matching `npm run test:artium`) whenever `ARTIUM_FIXTURE_ROOT` or `ARTIUM_FIXTURE_MANIFEST` is set (total `28` test files / `366` tests with an Artium fixture; `26` test files / `364` tests on a fresh offline checkout without Artium fixture env vars).
- **Offline failure propagation:** Temporarily adding a failing test (`tests/_verify-fail.test.ts`) caused `npm run test:selective` to fail (`tests 365`, `suites 6`, `pass 364`, `fail 1`) and exit with code `1`.
- **Hosted Artium invocation and failure propagation:** Running `ARTIUM_FIXTURE_ROOT=/nonexistent npm run test:selective` ran all 26 `tests/*.test.ts` files (`tests 364`, `pass 364`, `fail 0`) and then ran `npm run test:artium` across both `tests/artium/artium-b5-2.test.ts` and `tests/artium/artium.test.ts` (`tests 2`, `pass 0`, `fail 2`), exiting with code `1`.
