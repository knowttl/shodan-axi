Establishes `npm run check` as the single canonical full offline suite command (`npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test`), aliases `test:selective` directly to `npm run check`, and removes the hand-kept slice selector (`scripts/check-slice.ts`, `check:slice`, and `SHODAN_TEST_SLICE`/`ARTIUM_EXPECT_B1_1_READS` filtering in the Artium tests).

### Clean fix check
- **Root cause:** Hand-kept maps of which tests cover which files could not be kept complete in other axi repos; every review round found tests they skipped. A suite this short gains little from selection.
- **Right layer:** One script alias (`"test:selective": "npm run check"`); no selection code or hand-kept test-file maps.
- **Quick patch rejected:** A partial selector.

### Changes
- `package.json`: updated `check` to run `npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test`, set `test:selective` and `prepack` to `npm run check`, and removed `check:slice`.
- `scripts/check-slice.ts`: deleted the slice/path test-selection script.
- `tests/artium/artium.test.ts` and `tests/artium-cases.ts`: removed `SHODAN_TEST_SLICE` and `ARTIUM_EXPECT_B1_1_READS` selector filtering so `npm run test:artium` unconditionally runs all hosted Artium cases when `ARTIUM_FIXTURE_ROOT` and `ARTIUM_FIXTURE_MANIFEST` are supplied.
- `README.md`: replaced the `check:slice` contributor instruction with `npm ci` and `npm run check` (`npm run test:selective` as its alias), keeping `npm run test:artium` documented separately for hosted Artium fixtures.
- `.no-mistakes.yaml`: has no `commands.test` entry and was left unchanged.
- `.github/workflows/release-please.yml`: `workflow_dispatch`-only; no GitHub workflow runs the test suite on push to `main`.

### Verification
- **Host run command:** `npm run test:selective` (calls `npm run check` -> `npm run build && npm run typecheck && eslint --flag unstable_native_nodejs_ts_config src && node scripts/check-generated.ts && npm test`)
- **Wall time:** `76.21s` (< 5 minutes)
- **1-minute load:** `2.62` before, `10.68` after
- **Exit code:** `0` (`tests 364`, `suites 6`, `pass 364`, `fail 0`)
- **Full-suite parity:** `npm run test:selective`, `npm run check`, and `npm test` execute the exact same 26 `tests/*.test.ts` files and `364` tests across `6` suites (`pass 364`, `fail 0`).
- **Failure propagation:** Temporarily adding a failing test (`tests/_verify-fail.test.ts`) caused `npm run test:selective` to fail (`tests 365`, `suites 6`, `pass 364`, `fail 1`) and exit with code `1`.
