#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
case "${LAB_IMAGE:-}" in default|google_apis) ;; *) exit 2 ;; esac
: "${RUNNER_TEMP:?}" "${ANDROID_HOME:?}"
evidence="$RUNNER_TEMP/android-lab-evidence"
mkdir -p "$evidence"
{ nproc; grep -E '^MemTotal:|^MemAvailable:' /proc/meminfo; df -Pm "$RUNNER_TEMP"; } > "$evidence/host.txt"
test -c /dev/kvm
sudo setfacl -m "u:$USER:rw" /dev/kvm
test -r /dev/kvm && test -w /dev/kvm
# Use only the disposable standard runner. Record package version.
if ! dpkg-query -W -f='${Status}' libpulse0 2>/dev/null | grep -Fxq 'install ok installed'; then
  timeout 120 sudo apt-get -o Acquire::Retries=1 update >"$evidence/apt-update.log" 2>&1
  timeout 120 sudo apt-get -y --no-install-recommends install libpulse0 >"$evidence/apt-install.log" 2>&1
fi
dpkg-query -W libpulse0 >"$evidence/libpulse.txt"
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
package="system-images;android-36;$LAB_IMAGE;x86_64"
# No disk cleanup, private downloads, tokens or caches.
timeout 480 "$sdk/sdkmanager" emulator platform-tools "$package" </dev/null
export PATH="$ANDROID_HOME/platform-tools:$PATH"
export ANDROID_USER_HOME="$RUNNER_TEMP/android-lab-home"
export ANDROID_AVD_HOME="$RUNNER_TEMP/android-lab-avd"
mkdir -p "$ANDROID_USER_HOME" "$ANDROID_AVD_HOME"
export ANDROID_SERIAL=emulator-5554
emulator="$ANDROID_HOME/emulator/emulator"
timeout 30 "$emulator" -version >"$evidence/emulator-version.txt" 2>&1
timeout 30 "$emulator" -accel-check >"$evidence/acceleration.txt" 2>&1
timeout 30 adb version >"$evidence/adb-version.txt"
grep -E '^(Pkg.Revision|AndroidVersion.ApiLevel|SystemImage.TagId|SystemImage.Abi)=' "$ANDROID_HOME/system-images/android-36/$LAB_IMAGE/x86_64/source.properties" >"$evidence/system-image.txt"
printf 'no\n' | timeout 60 "$sdk/avdmanager" create avd --name public-diagnostic --package "$package" --force
pid=""
cleanup() {
  rc=$?
  printf '%s\n' "$rc" >"$evidence/exit-code.txt"
  if [[ -n "$pid" ]]; then
    timeout 8 adb -s "$ANDROID_SERIAL" emu kill >/dev/null 2>&1 || true
    kill "$pid" 2>/dev/null || true
  fi
  # Only synthetic emulator logs; limit and restrict selection to known diagnostics.
  if [[ -f "$RUNNER_TEMP/emulator.log" ]]; then
    grep -Ei 'error|warning|kvm|accel|libpulse|panic' "$RUNNER_TEMP/emulator.log" | tail -c 65536 >"$evidence/emulator-diagnostics.txt" || true
  fi
}
trap cleanup EXIT
"$emulator" -avd public-diagnostic -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -no-metrics -gpu swiftshader_indirect -accel on -cores 2 -memory 3072 -partition-size 3072 >"$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
start=$SECONDS
while (( SECONDS - start < 240 )); do
  kill -0 "$pid"
  if [[ "$(timeout 8 adb -s "$ANDROID_SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" == 1 ]]; then
    break
  fi
  sleep 3
done
[[ "$(timeout 8 adb -s "$ANDROID_SERIAL" shell getprop sys.boot_completed | tr -d '\r')" == 1 ]]
printf '%s\n' "$((SECONDS-start))" >"$evidence/boot-seconds.txt"
# These are facts about the synthetic guest, not the host or any physical device.
timeout 8 adb -s "$ANDROID_SERIAL" shell getprop ro.build.fingerprint >"$evidence/guest-build.txt"
timeout 8 adb -s "$ANDROID_SERIAL" shell getprop ro.build.version.sdk >"$evidence/guest-api.txt"
test "$(tr -d '\r\n' <"$evidence/guest-api.txt")" = 36
timeout --kill-after=5s 330 python3 scripts/probe.py "$evidence/probe.json"
