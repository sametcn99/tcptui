# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.5.0] - 2026-12-20

### Added

- F7 records 60 seconds of peer history by application, highlights new destinations and saves JSON.
- Compare saved sessions offline with `--session`, `--compare` and `--json`.

### Changed

- Updated serde_json to 1.0.157 and refreshed the locked serde and pin-project-lite versions.

## [1.4.0] - 2026-11-26

### Added

- Windows, Linux, and macOS support for both binaries, with native IPv4 and IPv6 socket enumeration and platform configuration paths.
- Linux TCP byte counters, systemd services, exact-socket IPv4 and IPv6 connection closing, and optional eBPF TCP tracing.
- macOS socket and process inspection through libproc, TCP byte counters from nettop, and Apple code signature verification.
- Native CI for five OS and architecture combinations, release tarballs, DEB and RPM packages, a Homebrew formula, and an Arch package recipe.

### Fixed

- Snapshot failures preserve the live table and report the failure. CLI and frame-dump failures return a nonzero exit code.
- Windows IPv4 control requests use the correct port byte order. ETW subscribes to the Kernel-Network provider and handles IPv6 connect and disconnect events.
- VirusTotal uses the native TLS connector and retains its configuration across restarts.
- Process termination checks the captured process identity. Unix terminal cleanup runs on errors, and the Linux clipboard retains selection ownership during the session.

### Security

- Updated `url` and `rustix` to their patched versions.

## [1.3.0] - 2026-10-13

### Added
- `--dump-frame <FILE> [--frame-size WxH]`: render one live frame as text
  without a terminal (screenshots, golden files); release zips include
  generated 120x30 and 180x40 frame dumps.
- Command palette (`Ctrl+P`): fuzzy search over 22 commands with
  Up/Down/Enter navigation.
- Smart copy: `Ctrl+C` copies a TSV of all marked rows when any are
  marked, otherwise the selected row; JSON row copy via the context menu.
- Profile export/import (`P` popup, `e`/`i`): `[[profile]]` TOML files
  merged by name.
- Process details now include a system-traffic sparkline (last two
  minutes, unicode blocks).

### Fixed
- Filter `describe()` output now quotes free-text terms containing
  operator characters, making the round trip lossless (found by the new
  deterministic fuzz test with 2000 random expressions).
- Unit tests for the event layer: pause/presets, sort editor, context
  menu flow, palette execution, column drag-resize and horizontal wheel.
- CI runs `cargo audit` on every build.

## [1.2.0] - 2026-10-13

### Added
- Horizontal scrolling in the main table (Shift + mouse wheel): columns
  keep their exact widths instead of being squeezed, with scroll arrows
  in the block title hinting more content.
- Right-click context menu (details, close, kill, whois, watch, copy
  row/table/JSON, export).
- Column widths are now resizable by dragging the header edge with the
  mouse (persisted on release).
- Terminal bell option for alert rules ([notifications] bell, settings).
- GeoIP database path editable in the settings screen and persisted
  (previously the configured path was never written back).
- Event log: inline substring filter (/) and export to a timestamped
  text file (E).

### Fixed
- Bandwidth chart no longer spikes after unpausing (baseline refresh).
- Group nodes are actionable: Enter expands/collapses, K kills the
  grouped process, w/V target the group, process details work from the
  group header.
- Reverse DNS runs one thread per lookup; a slow DNS server cannot stall
  the resolution queue.
- tcpvcon --filter accepts the structured filter language (both
  --filter=EXPR and two-token form).
- compile_error! with a clear message on non-Windows targets.

## [1.1.0] - 2026-10-13

### Added
- Pause/resume live updates (`p`): while paused the title bar shows a
  `PAUSED` indicator, incoming snapshots are dropped before the diff runs
  so the table, colors, statistics and bandwidth chart hold still for
  inspection; ETW connect timestamps keep buffering so ages stay accurate
  after resuming; `F5` is inert while paused.
- Help popup rendered as a two-column grid: entries balanced across two
  aligned key columns with section headers kept in place, row-based
  scrolling (`j/k`, `PgUp/PgDn`) and a hint on the bottom border.

### Fixed
- Column headers were invisible in the main table: the header row was
  built as a single cell, clipping every title into the 2-character
  gutter. Headers are now one cell per column, aligned with the grid and
  still showing sort indicator arrows.
- Mouse click geometry was off by the header line: header clicks now hit
  the row inside the top border (sorting works again, Shift+click still
  appends a sort key) and body clicks select the correct row.
- Pending alerts covered the shortcut-hint line in the footer until
  acknowledged. The footer now grows to three lines while alerts are
  pending: the alert message (truncated to the terminal width) gets its
  own line and hints/statistics stay visible.

## [1.0.0] - 2026-10-13

### Added
- Category-based filter language: field expressions with comparison and
  regex operators, wildcards, byte units, `and`/`or`/`not` and parentheses
  (`process:chrome and tx>1MB`); live match count and inline errors while
  typing; filter history; quick presets on keys 1-8.
- Multi-key sort order editor (`o`); the chain persists in the config.
- Bandwidth chart (`B`): rolling per-interval Tx/Rx deltas with total and
  per-endpoint series.
- Alert rules (`A`): field expressions fire on newly appearing endpoints.
- Coloring rules (`A`, Colors tab): Wireshark-style row styles.
- Age column with first-seen timestamps carried through snapshot diffs.
- Top processes by endpoint count and by transferred bytes in statistics.
- Search term highlighting inside matching cells.
- Shift+arrow range marking for batch close/kill.
- GeoIP country column (feature `geoip`): MaxMind GeoLite2-Country
  database resolved per remote address with flags; soft-hidden without a
  database.
- Named view profiles (`P`): filter + sort + visibility as one keystroke.
- In-app settings screen (`M`) persisted to `%APPDATA%/tcptui/config.toml`.
- Process detail popup: Authenticode signature status (WinVerifyTrust) and
  the hosting user account.
- Experimental ETW mode (`--etw`): real connect/disconnect events from the
  Microsoft-Windows-Kernel-Network provider; true ages and transient
  connection logging; requires an elevated terminal and falls back to
  polling on any failure.
- Optional VirusTotal lookups (feature `virustotal`, `V` key) with an API
  key in config.toml.
- `tcpvcon`: `-j/--json` output.
- Themes: dark, light, gruvbox, nord, solarized-dark, solarized-light.
- GitHub Actions CI (fmt, clippy, tests, release build) and tag-triggered
  release workflow publishing zipped binaries with checksums.
- Scoop manifest under `packaging/scoop/`.
- MIT license.

### Fixed
- Running on the legacy Windows console (conhost): kitty keyboard
  enhancements are only enabled when supported, and fatal startup errors
  now keep the console open so double-clicked launches show the message.

## [0.4.0] - 2026-10-13
- Authenticode signature status and experimental ETW mode.

## [0.3.0] - 2026-10-13
- GeoIP country column, view profiles, settings screen.

## [0.2.0] - 2026-10-13
- Advanced filtering/sorting, bandwidth chart, alert and coloring rules.

## [0.1.0] - 2026-10-13
- Initial release: full endpoint table (TCP/UDP, IPv4/IPv6) with process,
  service and PID resolution; TCPView-style change highlighting; reverse
  DNS; search/filter/sort; close connection; end process; whois; export
  (CSV/TSV/JSON/TXT); clipboard; EStats byte counters; `tcpvcon` CLI.
