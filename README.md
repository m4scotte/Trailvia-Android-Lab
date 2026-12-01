# Android emulator diagnostics

Independent public diagnostic project using only a freshly created synthetic Android emulator. It contains no production application, map data, repository history, private endpoint, secret or private checkout. Do not add any of those to this repository. Do not use the project as a proxy for private CI jobs.

## Run

1. Create a new public repository with a `main` branch. Publish only these reviewed files. Do not fork another project, copy its Git history or add repository secrets.
2. In Actions, select **Public Android emulator diagnostics** → **Run workflow**, choose `default`, and run once. Then choose `google_apis` separately. No scheduled or push-triggered jobs.
3. Review job exit status and the evidence artifact. Record both image revisions, emulator and ADB versions, host resources, and report status. Stop on failure; inspect before running another experiment.

Standard GitHub-hosted public Ubuntu runner only. Both variants use Android API 36 x86_64, 2 guest cores, 3072 MiB guest RAM, software GPU and a fresh AVD. Host resources are measured, not assumed. SDK packages are resolved at run time, so compare only matching tool versions and otherwise mark comparison confounded. Disk space/SDK availability may block the run. No paid runners.

Checks: KVM, host launcher/version and acceleration, bounded boot, three consecutive 5-second CPU intervals at most 75% busy with valid focus and phone service, strict airplane/WiFi/mobile-data readback, two sampled empty framework inventories before and after a synthetic HTTP request over `adb reverse`. The listener is localhost-only and is cleaned up. A timeout, unknown framework layout or inconsistent state is failure, not success. The framework checks do not prove continuous offline state, packet isolation, application UID egress, all background ANRs or physical-device performance. The radio checks may not converge on some images; do not weaken them to hide failure.

## Local checks

`bash -n scripts/run-emulator.sh`

`python3 -m unittest discover -s scripts -p 'test_*.py' -v`

Local unit tests use synthetic observations; no real emulator is started by them. This is diagnostic work only and does not approve any application release. Artifacts have a short retention period and include only synthetic lab observations; public runs/logs and forks may persist. Never include a private token, private dependency, APK or production data. Follow GitHub Actions terms and Android SDK terms. Reference: https://docs.github.com/en/actions/reference/runners/github-hosted-runners and https://developer.android.com/studio/run/emulator-commandline.
