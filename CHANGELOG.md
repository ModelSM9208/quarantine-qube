# Changelog

## v1.0 (2026-12-29)

First public release.

### Added

- `qforward`: scans a batch with ClamAV and YARA, then forwards the clean files in one `qvm-copy-to-vm` call, so there is one dom0 dialog per batch. Destinations come from an allow-list.
- `qscan`: the only copy of the ClamAV flags. Raised limits, alerts for everything ClamAV would otherwise skip in silence, and a 3-day limit on signature age.
- `yara-update`: checks a YARA Forge release against its published hash, compiles and tests it, then replaces the old rules.
- `freshclam` settings for the Qubes updates proxy, and a dnf hook as a backup.
- dom0 policy for `qubes.Filecopy` and `qubes.OpenInVM`.
- `tests/test-qforward.sh`: 27 checks against the real scanners.

### Fixed before release

Both were found by the test suite:

- Hidden files in a batch were skipped without a word. They are now scanned like any other file.
- A file changed between its scan and the copy was still forwarded. Every file is now hashed again just before the copy, and any change refuses the whole batch.

### Known issues

- YARA warnings are shown but don't refuse a file. Only a match or an error does.
- Files of 2 GB and up are always refused, because ClamAV can't scan them.
- Non-ASCII characters in filenames are displayed as `?`. The files themselves are forwarded unchanged.
- The two optional lines at the end of the policy snippet, which stop `media` sending files out, have not been tested on a live system.
