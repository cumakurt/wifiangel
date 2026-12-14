# WiFiAngel application boundaries

The standard-library entry point handles help, diagnostics and offline previews before importing the interactive application. This keeps report reading independent of root, network tools and optional Python packages.

## Offline workflow

- `app/offline.py` parses arguments and performs environment checks. It imports the Rich dashboard only when requested.
- `app/report_library.py` separates filesystem discovery, sorting and bounded HTML parsing. Counts are available only when all three standard metrics are present. The preview reads at most 64 KiB for files above 8 MiB, verifies file identity and modification time, and returns metadata from the open file.
- `app/ui/report_dashboard.py` handles terminal layout and actions. Search, sort and page navigation reuse one index. Only explicit open and compare actions read report bodies.
- A marked offline environment routes the launcher to the offline home menu. Its health check probes that environment in an isolated Python process with a five-second timeout. The offline tests include a temporary installation with no wireless modules.

## Session ownership

- `app/context/runtime_state.py` defines the per-session data and injected dependencies. `WiFiAngel` initializes this state and connects existing controllers to services.
- `app/controllers/` owns navigation. The Tools controller uses a single grouped option registry. The main controller owns the background thread handle.
- `app/services/runtime_helpers.py` takes snapshots of mutable records under the session lock. Render outside the lock.
- `app/services/system/lifecycle_service.py` waits for background work and runs outstanding recovery actions independently. It remembers only completed shutdowns, retries transient child process and adapter failures once, and returns a nonzero exit status on incomplete recovery.
- `adapters/system_tools/runner.py` tracks processes returned by its own `popen`. Other process owners remain responsible for stopping their own children. Never terminate a process by global name.

## Data and presentation

- `app/privacy.py` supplies single-line log sanitization and atomic private writes.
- `app/logger.py` creates isolated loggers for each session. New rows use tab-separated fields. The report reader supports legacy rows.
- `reports/html.py` publishes complete HTML files with a hard link so concurrent exports cannot overwrite each other. The masked export omits identifiers, raw labels, paths and logs. Private reports may contain sensitive metadata.
- `app/ui/` contains shared Rich components and style tokens. Use literal text for external data and reserve markup for trusted UI text.
- `scripts/capture_tui_screens.py` reuses the main, tools, statistics and session list renderers with sample data. Other screenshots are illustrative.

## Verification

Run the hardware-free checks described in the README. A passing simulation does not verify recovery on actual hardware. Treat previous report files as sensitive even after upgrading.
