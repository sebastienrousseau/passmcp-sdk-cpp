<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0002 - Approved CI dependencies: ClusterFuzzLite and build provenance

**Status:** Accepted · **Date:** 2026-12-02

## Context

The library has no third-party dependencies and CI keeps its own short:
pinned first-party GitHub actions and a hash-locked REUSE tool. Two
capabilities need third-party code that we should not write ourselves:

- **Continuous fuzzing.** The libFuzzer targets in `fuzz/` run locally
  (`make fuzz`) and their seed corpus replays in `make check`, but nothing
  fuzzed a pull request's change. OpenSSF Scorecard's Fuzzing check, and
  Google's guidance for projects outside OSS-Fuzz, point to
  ClusterFuzzLite.
- **Release provenance.** Signed SLSA provenance for the release archive
  needs GitHub's attestation action, which signs through Sigstore.

## Decision

The maintainer approved these dependencies by name on 2026-12-02:

| Dependency | Publisher | Used by | Pinned as |
|---|---|---|---|
| `google/clusterfuzzlite/actions/build_fuzzers` and `run_fuzzers` | Google | `.github/workflows/cflite_pr.yml` | full commit SHA of `v1` |
| `gcr.io/oss-fuzz-base/base-builder` (with the `clusterfuzzlite-build-fuzzers` and `clusterfuzzlite-run-fuzzers` images the actions run) | Google (OSS-Fuzz) | `.clusterfuzzlite/Dockerfile` | image digest |
| `actions/attest-build-provenance` | GitHub | `.github/workflows/release.yml` | full commit SHA |

`.clusterfuzzlite/build.sh` compiles the SDK and the existing fuzz targets
with the image's clang directly, so the image installs nothing further.
ClusterFuzzLite fuzzes each pull request that touches `src/`, `include/`
or `fuzz/` for 300 seconds under AddressSanitizer and
UndefinedBehaviorSanitizer.

## Consequences

- No runtime or build dependency of the library changes; these run only
  in CI.
- Dependabot tracks the actions and the base image digest.
- Any further dependency still needs its own approval; this one does not
  extend to other fuzzing engines or registries.
