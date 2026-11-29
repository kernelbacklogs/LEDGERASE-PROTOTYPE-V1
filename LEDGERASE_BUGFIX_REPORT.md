# LEDGERASE bug-fix report (commit-linked)

Branch: `bug-fix` · Base: `e038fc5736be964f7cec5aaf7f9562071179633d` ·
Code head: `807aa45` · Date: 2026-11-20

This reports the remediation of the defects recorded in
`LEDGERASE_USB_HARDWARE_VALIDATION.md` (job `20261119T175003Z-3183`, evidence
`EV-00127`, verdict **FAILED / NOT VALIDATED**) and the verification work that
followed. The original hardware verdict is deliberately not changed: these
fixes were verified against temporary files and synthetic sysfs trees, not
against the USB device.

## Fixes by commit

| Commit | Defect | Change | Regression coverage |
|---|---|---|---|
| `f0d4157` | Build integrity | Excluded broken, untracked local compatibility sources from the build; the files themselves were left untouched | Full build/test suite |
| `a397824` | BUG-01 / BUG-09 | `erase-file --dry-run` renders its record and returns before confirmation and any overwrite | `test_config_enforcement.cpp::testSingleFileDryRunIsNonDestructive` |
| `15233ed` | BUG-03 / BUG-04 / (BUG-05 evidence layer) | Full read-back uses the supplied capacity instead of `fstat` size, covers a partial final sector, and separates mismatch (`FAIL`) from unread sectors (`INCONCLUSIVE`); `verify` now shows the recorded verification and says it was not re-run against the device | `test_readback_verification.cpp` (new suite); manual `verify EV-00171` |
| `0fcf963` | BUG-02 / BUG-05 | `REJECTED` or `INCONCLUSIVE` validation exits non-zero; the evidence index status is derived from validation, not execution state alone | `test_config_enforcement.cpp::testSanitizeRejectedExitsNonZero`; manual USB-drop simulation: RC `0` → `1` with `Sanitization completed but validation was REJECTED: Verification failed: FAIL`; `evidence search --status FAILED` |
| `54deca8` | BUG-07 / BUG-08 / BUG-15 | Text `report --output` writes the rendered report and canonical hash to the file; `evidence fetch` honors `--output-dir` (and keeps `--output` as a compatible spelling); date filter test uses the actual UTC date | `test_evidence_db.cpp` |
| `a4bfa24` | Build integrity | Kept `test_evidence_db.cpp` compiling with `BUILD_CLI=OFF` (`-Werror=unused-function`) | Library-only build |
| `e4fa9df` | BUG-06 | RAID detection is tri-state; sysfs must positively establish "no RAID", and an undetermined state is a **critical, blocking** failure. Disk images are explicitly not subject to a block-device RAID check | `test_raid_status.cpp` (new suite), using a synthetic sysfs tree |
| `4a7e52c` | BUG-10 | `supported_actions` is reconciled with the capability rows: a `SUPPORTED` host overwrite is listed as `Host Overwrite`. Reconciliation is idempotent and applied to both real and mock detectors | `test_device_identification.cpp::testSupportedActionsAgreeWithCapabilities`; manual `capabilities /dev/sdf --simulation --json` |
| `04bf034` | BUG-11 | The destructive-mode banner is printed only by `sanitize`, the one command that can write to the target | `test_config_enforcement.cpp::testReadOnlyCommandsDoNotShowDestructiveBanner` |
| `807aa45` | BUG-12 | `getVerificationPlan` takes the read-back depth; `applyVerifyDepth` regenerates the steps after the CLI selects `--verify full`; short and long plan reports state the selected depth | `test_readback_verification.cpp::testVerificationPlanReflectsSelectedDepth`; `test_config_enforcement.cpp::testPlanTextReflectsVerifyDepth` |

## Verification

All three configurations were rebuilt from the head commit with
`-DFETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON=/home/rust/Projects/v1-sih/build/_deps/nlohmann_json-src`.

| Build | Command | Result |
|---|---|---|
| Debug | `cmake -DCMAKE_BUILD_TYPE=Debug … && ctest --output-on-failure` | **22/22 passed** |
| Release | `cmake -DCMAKE_BUILD_TYPE=Release … && ctest --output-on-failure` | **22/22 passed** |
| Library only | `cmake -DBUILD_CLI=OFF … && ctest --output-on-failure` | **18/18 passed**; `test_evidence_db` reports `Skipped` because its CLI half has no binary; its library half still runs |

Manual checks after the fixes:

- `capabilities /dev/sdf --simulation --json` reports `"host_overwrite": "SUPPORTED"`
  together with `"supported_actions": ["Host Overwrite"]`.
- `capabilities <disk image>` and `plan <disk image>` no longer print an
  overwrite warning; `sanitize <disk image> --dry-run` still does.
- `plan <disk image> --assurance clear` says "read-back of sampled sectors";
  adding `--verify full` says "full read-back of every sector", and the verbose
  plan lists "Verification Depth: full" and "Read back every sector".
- The USB-drop simulation exits `1`, and `evidence search --status FAILED`
  lists the rejected job. Records indexed as `SUCCESS` before `0fcf963` are
  pre-fix entries, not new results.

## Safety and scope

No hardware sanitization was attempted. No command in this work opened, wrote
to, or erased `/dev/nvme0n1` or any of its partitions. Fixtures were temporary
files, synthetic `/sys`-shaped directories, and `/dev/zero` / `/dev/null`.
The untracked compatibility sources (`src/device/capability_legacy.cpp`,
`src/platform/platform.hpp`, `src/platform/linux/platform_linux.cpp`,
`src/device/device_safety.hpp`, `tests/test_platform.cpp`) and all other
untracked documents remain present; only their inclusion in the build was
excluded by `f0d4157`.

## Remaining limitations

- **BUG-13** (source / tested-binary correspondence): the fixes were verified
  from fresh known-commit builds, but the original USB device was not re-tested.
  A new hardware run is required before the validation verdict can change.
- **BUG-14** (pre-existing evidence-database findings): the default database
  retains its old records and missing artifact references. This work did not
  rewrite or migrate them.
- The untracked compatibility/backend sources are preserved but not integrated;
  `BUILD_CLI=OFF` and the full CLI suite both build without them.
