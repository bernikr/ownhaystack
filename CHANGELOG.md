<!--
SPDX-FileCopyrightText: 2026 bernikr <me@berni.kr>

SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

---

## [1.1.1] - 2026-11-30

### Fixed
- Release Docker images now use the release tag version (for example `1.2.3`) for the image `VERSION` instead of the branch name.

---

## [1.1.0] - 2026-11-30

### Changed
- Relicensed the project from GPL v3 to MIT. Prior releases through v1.0.0 remain GPL v3.
- Source modules now live in the `ownhaystack` package, and the project is installed and started as a module (`python -m ownhaystack`) instead of running `main.py` directly.
- The Docker image now uses a multi-stage build with a uv builder and a distroless runtime containing only the installed virtualenv and managed Python. It runs as non-root user `65532`, accepts a `VERSION` build arg, and sets `PYTHONUNBUFFERED`.
- The Docker image workflow now runs on every branch push, adds a major-version tag to release builds, and passes the ref, short commit SHA, and UTC build timestamp to the image as its `VERSION` build arg.
- The project now targets Python 3.15 (`requires-python = "==3.15.*"`), the `.python-version` pin was removed, and `uv.lock` was regenerated for 3.15-only wheels.
- The application version is now read from the `VERSION` environment variable (defaulting to `unspecified`) instead of being hardcoded in `ownhaystack/main.py`. The release workflow no longer rewrites the source file.
- Split the AirTag report decryption and key-derivation helpers into `ownhaystack/airtag_crypto.py`, licensed Apache-2.0 and derived from [hatomist/openhaystack-python](https://github.com/hatomist/openhaystack-python). The rest of the project remains MIT.

---

## [1.0.0] - 2026-11-30

### Added
- Dependency-free unit tests for the Find My request builder and response parser.

### Changed
- Location reports are now downloaded from Apple's Find My v2 endpoint (`/findmyservice/v2/fetch`) with one fetch object per advertisement key, so batched queries no longer return reports for only one key.
- `created_at` on published locations now uses the decrypted report's own timestamp, since the v2 response no longer includes Apple's publish date.

---

## [0.1.3] - 2025-03-05

### Fixed
- The version bump script now includes `uv.lock` in the release commit.

---

## [0.1.2] - 2025-03-05

### Changed
- The version bump script now refreshes `uv.lock` with `uv lock`.

---

## [0.1.1] - 2025-03-05

### Added
- Initial release.
- Download and decryption of location reports from Apple's Find My network.
- Conversion of private Find My keys to public keys.
- Publishing of decrypted locations to an MQTT broker in the OwnTracks JSON format.
- Support for public and self-hosted Anisette servers.
- Interactive Apple ID authentication, including SMS and trusted-device two-factor authentication.
- Docker Compose setup with the OwnHaystack, Mosquitto, Anisette and OwnTracks Recorder services.
- Configuration through environment variables.
- Version bump script.
- GitHub Actions workflow for publishing Docker images.

### Changed
- Renamed the project from Macless Haystack OwnTracks to OwnHaystack.

### Fixed
- Improved Anisette authentication compatibility.
- Print tracebacks when unexpected errors occur.
