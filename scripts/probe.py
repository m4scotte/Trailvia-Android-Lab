"""Standalone disposable-emulator diagnostic; no application or private data."""
import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

SERIAL = 'emulator-5554'


def adb(*args, timeout=8, data=None):
    p = subprocess.run(['adb', '-s', SERIAL, *args], input=data, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f'adb {args[0]} exited {p.returncode}')
    return p.stdout.replace('\r', '')


def counters(text):
    row = next((line.split() for line in text.splitlines() if line.startswith('cpu ')), None)
    if row is None or len(row) < 9:
        raise ValueError('missing aggregate CPU counters')
    values = [int(x) for x in row[1:9]]
    if any(v < 0 for v in values):
        raise ValueError('invalid CPU counters')
    return sum(values), values[3] + values[4]


def busy(before, after):
    total, idle = after[0] - before[0], after[1] - before[1]
    if total <= 0 or not 0 <= idle <= total:
        raise ValueError('invalid CPU interval')
    return (total - idle) / total


def network_empty(text):
    """Strict sampled framework observation, NOT a packet isolation proof."""
    lines = text.splitlines()
    if not text.endswith('\n') or '\x00' in text or '\ufffd' in text:
        return False
    if re.search(r'(?im)^\s*(Permission Denial|Error dumping|Can.t find service|Exception occurred)', text):
        return False
    prefixes = ('NetworkProviders for:', 'Active default network:', 'Current Networks:',
                'Status for known UIDs:', 'Network Requests:', 'Legacy network activity:')
    positions = [[i for i, line in enumerate(lines) if line.startswith(p)] for p in prefixes]
    if any(len(p) != 1 for p in positions):
        return False
    indices = [p[0] for p in positions]
    if indices != sorted(indices) or len(set(indices)) != len(indices):
        return False
    _, default, start, end, _, legacy = indices
    if lines[default].strip() != 'Active default network: none' or any(s.strip() for s in lines[start+1:end]):
        return False
    remaining = [s.strip() for s in lines[legacy+1:] if s.strip()]
    for key, value in [('mDefaultNetwork=', 'null'), ('WiFi active networks:', ' {}'), ('Cellular active networks:', ' {}')]:
        if [s for s in remaining if s.startswith(key)] != [key + value]:
            return False
    footer = ('Multicast routing supported: ', 'Background firewall chain enabled: ', 'IngressToVpnAddressFiltering: ')
    return len(remaining) >= 3 and all(s in (p+'true', p+'false') for s,p in zip(remaining[-3:], footer))


def http_valid(response, token):
    # adb shell may remove CR; HTTP/1.x status and exact body both required.
    header, sep, body = response.partition('\n\n')
    return bool(sep and re.match(r'^HTTP/1\.[01] 200(?: |$)', header) and body == token)


def focus_observation(text):
    """Require one explicit, non-error focused window; retain bounded evidence."""
    lines = [line.strip() for line in text.splitlines()
             if line.strip().startswith('mCurrentFocus=')]
    result = {'valid': False, 'reason': 'missing', 'lines': [line[:240] for line in lines[:4]],
              'count': len(lines)}
    if len(lines) != 1:
        result['reason'] = 'missing' if not lines else 'ambiguous'
    elif re.search(r'ANR|not responding|application error', lines[0], re.I):
        result['reason'] = 'system-error'
    elif not lines[0].removeprefix('mCurrentFocus=').strip() or 'null' in lines[0]:
        result['reason'] = 'no-window'
    else:
        result.update(valid=True, reason='focused')
    return result


def readiness(report):
    end = time.monotonic() + 180
    streak = 0
    before = counters(adb('shell', 'cat', '/proc/stat'))
    while time.monotonic() + 5 < end:
        time.sleep(5)
        after = counters(adb('shell', 'cat', '/proc/stat'))
        fraction = busy(before, after)
        before = after
        window = adb('shell', 'dumpsys', 'window', timeout=10)
        focus = focus_observation(window)
        valid_focus = focus['valid']
        if not report['readiness']:
            # Compare the previous query, without using it to bypass the gate.
            report['legacyFocusQuery'] = focus_observation(adb('shell', 'dumpsys', 'window', 'windows', timeout=10))
        phone = adb('shell', 'service', 'check', 'phone').strip() == 'Service phone: found'
        streak = streak + 1 if fraction <= .75 and valid_focus and phone else 0
        report['readiness'].append({'busyFraction': round(fraction, 4), 'focusValid': valid_focus, 'focus': focus, 'phoneFound': phone, 'streak': streak})
        if streak >= 3:
            return
    raise RuntimeError('guest readiness deadline')


def radio(report):
    adb('shell', 'cmd', 'connectivity', 'airplane-mode', 'enable')
    end = time.monotonic() + 90
    for _ in range(8):
        if time.monotonic() + 5 >= end:
            break
        row = {}
        for name in ('wifi', 'data'):
            try:
                adb('shell', 'svc', name, 'disable', timeout=5)
                row[name + 'Command'] = True
            except (RuntimeError, subprocess.TimeoutExpired):
                row[name + 'Command'] = False
        for key in ('airplane_mode_on', 'wifi_on', 'mobile_data'):
            row[key] = adb('shell', 'settings', 'get', 'global', key, timeout=5).strip()
        report['radio'].append(row)
        if row == {'wifiCommand': True, 'dataCommand': True, 'airplane_mode_on': '1', 'wifi_on': '0', 'mobile_data': '0'}:
            return
        time.sleep(2)
    raise RuntimeError('radio readback did not converge')


def observe(report, phase):
    for i in range(2):
        text = adb('shell', 'dumpsys', 'connectivity', timeout=10)
        ok = network_empty(text)
        report['network'].append({'phase': phase, 'sample': i+1, 'emptyFrameworkInventory': ok})
        if not ok:
            raise RuntimeError('framework inventory active, incomplete or unsupported')
        if i == 0:
            time.sleep(2)


def response_observation(response, token):
    """Record response shape without publishing the random challenge or raw data."""
    header, sep, body = response.partition('\n\n')
    return {'responseChars': len(response), 'headerSeparator': bool(sep),
            'http200': bool(re.match(r'^HTTP/1\.[01] 200(?: |$)', header)),
            'bodyChars': len(body), 'expectedBodyChars': len(token),
            'bodyMatches': body == token, 'valid': http_valid(response, token)}


# Fixed synthetic request; the guest shell generates its own input instead of
# depending on host-to-shell stdin forwarding or PTY behavior.
GUEST_REQUEST = (r"printf 'GET /probe HTTP/1.0\r\nHost: localhost\r\n\r\n'"
                 " | toybox nc -w 5 -W 5 -q 5 127.0.0.1 8765")


def guest_http_request():
    return adb('shell', '-T', '-n', GUEST_REQUEST, timeout=15)


def mapping_verified(raw):
    rows = [line.split() for line in raw.splitlines() if line.strip()]
    return sum(len(row) == 3 and row[1:] == ['tcp:8765', 'tcp:8765']
               for row in rows) == 1 and sum('tcp:8765' in row[1:2] for row in rows) == 1


def host_control(port):
    client = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        client.request('GET', '/host-control')
        response = client.getresponse()
        return response.status == 200 and response.read(64) == b'host-control-ok'
    finally:
        client.close()


def reverse_fixture(report):
    token = secrets.token_hex(16)
    seen, matched, written = (threading.Event() for _ in range(3))
    accepted = []
    evidence = {'mappingCreated': False, 'clientReturned': False,
                'hostControlPassed': False, 'mappingReadbackVerified': False}
    report['reverseEvidence'] = evidence
    class Server(http.server.ThreadingHTTPServer):
        def get_request(self):
            sock, address = super().get_request()
            accepted.append(True)
            sock.settimeout(8)
            return sock, address
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            if self.path == '/host-control':
                body = b'host-control-ok'
            else:
                seen.set()
                if self.path != '/probe':
                    self.send_error(404)
                    return
                matched.set()
                body = token.encode('ascii')
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if self.path == '/probe':
                written.set()
    with Server(('127.0.0.1', 8765), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        baseline = None
        try:
            evidence['hostControlPassed'] = host_control(server.server_port)
            baseline = len(accepted)
            evidence['hostControlAcceptedSockets'] = baseline
            if not evidence['hostControlPassed'] or baseline != 1:
                raise RuntimeError('host loopback control failed')
            adb('reverse', 'tcp:8765', 'tcp:8765')
            evidence['mappingCreated'] = True
            evidence['mappingReadbackVerified'] = mapping_verified(adb('reverse', '--list'))
            if not evidence['mappingReadbackVerified']:
                raise RuntimeError('reverse mapping readback missing or ambiguous')
            evidence['clientMode'] = 'guest-generated-no-host-stdin'
            result = guest_http_request()
            evidence['clientReturned'] = True
            evidence['response'] = response_observation(result, token)
            if not evidence['response']['valid']:
                raise RuntimeError('local ADB reverse fixture mismatch')
        finally:
            if evidence['mappingCreated']:
                try: adb('reverse', '--remove', 'tcp:8765')
                except (RuntimeError, subprocess.TimeoutExpired): pass
            server.shutdown()
            evidence.update(serverAcceptedSocketsAfterHostControl=None if baseline is None else len(accepted)-baseline,
                            serverSawGet=seen.is_set(), serverMatchedPath=matched.is_set(),
                            serverWroteBody=written.is_set())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Refusing to modify any non-GitHub-hosted CI device')
    report = {'status': 'FAIL', 'readiness': [], 'radio': [], 'network': [], 'reverseFixture': False,
              'scope': 'disposable emulator only; no APK, app UID or continuous packet isolation test'}
    try:
        readiness(report)
        radio(report)
        observe(report, 'before-local-fixture')
        reverse_fixture(report)
        report['reverseFixture'] = True
        observe(report, 'after-local-fixture')
        report['status'] = 'PASS'
    except (RuntimeError, ValueError, OSError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
        report['failure'] = str(exc)[:240]
    finally:
        args.report.write_text(json.dumps(report, indent=2)+'\n')
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
