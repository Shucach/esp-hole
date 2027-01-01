#!/usr/bin/env bash
# run_tests.sh - every EspHole test that needs no hardware, in one command.
# Run it after every change before calling the work done (see the esphole-dev
# and esphole-testing skills).
#
#   tools/run_tests.sh            host C tests (ASan/UBSan) + API contract + init order + release tool
#                                 + web UI tests
#                                 + C3 and S3 firmware builds (no new warnings allowed)
#   tools/run_tests.sh --quick    the same without the firmware builds (~1 min)
#   tools/run_tests.sh --coverage also writes host/build/coverage.txt (+ HTML in host/build/cov/)
#   tools/run_tests.sh --device IP [--password PW]   additionally runs tools/device_test.py
#                                 against a flashed board (DNS port 53, web port 80)
#
# Environment: EH_HOSTS=<StevenBlack hosts file> enables the real-list host test
# (default: the file is used when it exists at $EH_HOSTS), IDF_PATH (default
# ~/esp/esp-idf-v5.5.7), LOG_DIR (default host/build/test-logs).
# Needs socket access (the host tests start fake upstream DNS servers on
# 127.0.0.1); run from Claude Code with the sandbox disabled.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
QUICK=0 COVERAGE=0 DEVICE="" PASSWORD="${EH_PASSWORD:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --coverage) COVERAGE=1 ;;
    --device) DEVICE="$2"; shift ;;
    --password) PASSWORD="$2"; shift ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
  shift
done
export IDF_PATH="${IDF_PATH:-$HOME/esp/esp-idf-v5.5.7}"
LOG_DIR="${LOG_DIR:-$ROOT/host/build/test-logs}"
mkdir -p "$LOG_DIR"
HOSTS_ARG=""
if [ -n "${EH_HOSTS:-}" ] && [ -f "$EH_HOSTS" ]; then HOSTS_ARG="HOSTS=$EH_HOSTS"; fi

declare -a RESULTS=()
FAILED=0
step() { # name, log file, command...
  local name="$1" log="$2"; shift 2
  local t0=$SECONDS
  printf '%-34s' "$name"
  if "$@" >"$log" 2>&1; then
    printf 'ok    (%ds)\n' $((SECONDS - t0)); RESULTS+=("ok    $name")
  else
    printf 'FAIL  (%ds)  log: %s\n' $((SECONDS - t0)) "$log"; RESULTS+=("FAIL  $name"); FAILED=1
    tail -25 "$log" | sed 's/^/    | /'
  fi
}

host_tests() {
  make -C host test $HOSTS_ARG || return 1
  # a sanitizer report fails the run even if every check passed
  ! grep -qE "ERROR: AddressSanitizer|runtime error:|LeakSanitizer" "$LOG_DIR/host.log"
}
web_tests() {
  node --check web/app.js || return 1
  [ -d web/node_modules/jsdom ] || (cd web && npm install --no-audit --no-fund) || return 1
  (cd web && npm test)
}
fw_build() { # build dir, extra idf.py args...
  local dir="$1"; shift
  bash -c 'export PATH=/opt/homebrew/opt/python@3.13/libexec/bin:$PATH; . "$IDF_PATH/export.sh" >/dev/null 2>&1; cd "$0" && idf.py "$@" build' "$ROOT" -B "$dir" "$@" || return 1
  # project code must build without warnings
  ! grep -E "(warning|error):" "$LOG_DIR/fw-$(basename "$dir").log" | grep -v "/.espressif/" | grep -q "$ROOT/\(main\|components\)"
}

step "host unit tests (ASan/UBSan)" "$LOG_DIR/host.log" host_tests
grep -E "checks, [0-9]+ failures" "$LOG_DIR/host.log" | tail -1 | sed 's/^/    /'
step "API contract (firmware vs UI)" "$LOG_DIR/contract.log" python3 tools/check_api_contract.py
step "start-up order (app_main)" "$LOG_DIR/init-order.log" python3 tools/check_init_order.py
step "release tool (signatures)" "$LOG_DIR/release.log" python3 tools/test_release.py
step "web UI tests (jsdom + mock)" "$LOG_DIR/web.log" web_tests
grep -E "^# (pass|fail)" "$LOG_DIR/web.log" | tr '\n' ' ' | sed 's/^/    /'; echo
if [ $COVERAGE = 1 ]; then
  step "coverage report" "$LOG_DIR/coverage.log" make -C host coverage $HOSTS_ARG
  grep -E "^TOTAL" host/build/coverage.txt | sed 's/^/    /'
fi
if [ $QUICK = 0 ]; then
  step "firmware build ESP32-C3" "$LOG_DIR/fw-build.log" fw_build build -D IDF_TARGET=esp32c3
  grep -E "esphole.bin binary size" "$LOG_DIR/fw-build.log" | tail -1 | sed 's/^/    /'
  step "firmware build ESP32-S3" "$LOG_DIR/fw-build-s3.log" fw_build build-s3 -D SDKCONFIG=build-s3/sdkconfig -D IDF_TARGET=esp32s3
  grep -E "esphole.bin binary size" "$LOG_DIR/fw-build-s3.log" | tail -1 | sed 's/^/    /'
fi
if [ -n "$DEVICE" ]; then
  if [ -n "$PASSWORD" ]; then
    step "device test $DEVICE" "$LOG_DIR/device.log" python3 tools/device_test.py "$DEVICE" --password "$PASSWORD" --burst 100
  else
    step "device test $DEVICE" "$LOG_DIR/device.log" python3 tools/device_test.py "$DEVICE" --burst 100
  fi
  grep -E "passed, [0-9]+ failed" "$LOG_DIR/device.log" | sed 's/^/    /'
fi

echo
printf '%s\n' "${RESULTS[@]}"
if [ $FAILED = 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $FAILED
