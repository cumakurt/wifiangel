#!/usr/bin/env bash
# Run the privacy, UI, reporting and cleanup checks without a live adapter.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

python_bin="${PYTHON:-python3}"
if [[ -z "${PYTHON:-}" && -f .venv/.wifiangel-offline ]]; then
  python_bin=.venv/bin/python
fi
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
checks=(
  tests/test_{ui_render,runtime_helpers,speed_helpers,safety,runner,bootstrap}.py
  tests/test_{cleanup,reports,logger,sessions,wifi_adapter,regressions,dashboard,audit_fixes}.py
  tests/test_mitm_service.py::MitmServiceTests::test_restore_settings_never_flushes_host_tables
  tests/test_evil_twin_iptables.py::{EvilTwinIptablesTests,MitmNatTests}::test_remove_reports_runner_errors
  tests/test_evil_twin_iptables.py::{EvilTwinIptablesTests,MitmNatTests}::test_teardown_never_flushes_builtin_tables
)

for theme in dark light; do
  printf 'WiFiAngel · %s\n' "$theme"
  WIFIANGEL_THEME="$theme" "$python_bin" -B -m pytest -p no:cacheprovider -q -W error --tb=short "${checks[@]}"
done
