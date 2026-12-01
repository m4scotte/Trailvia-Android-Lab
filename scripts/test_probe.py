import socket
import subprocess
import unittest
from unittest.mock import patch
from probe import busy, counters, network_empty, http_valid, focus_observation, response_observation, guest_http_request, GUEST_REQUEST, mapping_verified, reverse_fixture

EMPTY = '''NetworkProviders for:
Active default network: none
Current Networks:
Status for known UIDs:
Network Requests:
Legacy network activity:
  mDefaultNetwork=null
  WiFi active networks: {}
  Cellular active networks: {}
Multicast routing supported: true
Background firewall chain enabled: false
IngressToVpnAddressFiltering: true
'''


class ProbeTest(unittest.TestCase):
    def test_cpu(self):
        self.assertEqual(counters('cpu  1 2 3 4 5 6 7 8 9 10\ncpu0 0'), (36, 9))
        self.assertAlmostEqual(busy((100, 40), (200, 115)), .25)
    def test_bad_cpu(self):
        for args in [((100, 40), (100, 40)), ((100, 40), (200, 150))]:
            with self.assertRaises(ValueError): busy(*args)
        with self.assertRaises(ValueError): counters('cpu0 1 2')
    def test_empty(self): self.assertTrue(network_empty(EMPTY))
    def test_active(self):
        for text in [EMPTY.replace('none', '100'), EMPTY.replace('Current Networks:\n', 'Current Networks:\n  NetworkAgentInfo\n'), EMPTY.replace('mDefaultNetwork=null', 'mDefaultNetwork=101'), EMPTY.replace('WiFi active networks: {}', 'WiFi active networks: {101}')]:
            self.assertFalse(network_empty(text))
    def test_truncated(self):
        for marker in ('Network Requests:', 'Legacy network activity:', 'IngressToVpnAddressFiltering:'):
            self.assertFalse(network_empty(EMPTY.split(marker)[0]))
    def test_malformed(self):
        for text in [EMPTY+'extra\n', 'Permission Denial\n'+EMPTY, EMPTY.replace('Current Networks:', 'Current Networks:\nCurrent Networks:'), EMPTY.rstrip(), EMPTY.replace('mDefaultNetwork=null', 'mDefaultNetwork=null\n  mDefaultNetwork=1')]:
            self.assertFalse(network_empty(text))
    def test_focus_observation(self):
        self.assertTrue(focus_observation('  mCurrentFocus=Window{abc u0 launcher}\n')['valid'])
        for raw, reason in [('other field', 'missing'), ('mCurrentFocus=null', 'no-window'),
                            ('mCurrentFocus=', 'no-window'), ('mCurrentFocus=Window{ANR}', 'system-error'),
                            ('mCurrentFocus=Window{Application Error}', 'system-error'),
                            ('mCurrentFocus=Window{a}\nmCurrentFocus=Window{b}', 'ambiguous')]:
            with self.subTest(raw=raw):
                result = focus_observation(raw)
                self.assertFalse(result['valid'])
                self.assertEqual(result['reason'], reason)

    def test_focus_evidence_bounded(self):
        result = focus_observation('\n'.join('mCurrentFocus=Window{'+'x'*500+'}' for _ in range(8)))
        self.assertEqual(result['count'], 8)
        self.assertEqual(len(result['lines']), 4)
        self.assertTrue(all(len(line) <= 240 for line in result['lines']))

    def test_response_observation_valid(self):
        result = response_observation('HTTP/1.0 200 OK\n\nabc', 'abc')
        self.assertTrue(result['valid'])
        self.assertTrue(result['bodyMatches'])
        self.assertEqual(result['bodyChars'], 3)
        self.assertNotIn('abc', str(result))

    def test_response_observation_missing(self):
        result = response_observation('', 'abc')
        self.assertFalse(result['valid'])
        self.assertFalse(result['headerSeparator'])
        self.assertEqual(result['responseChars'], 0)

    def test_response_observation_partial(self):
        result = response_observation('HTTP/1.0 200 OK\n\nab', 'abc')
        self.assertTrue(result['http200'])
        self.assertTrue(result['headerSeparator'])
        self.assertFalse(result['bodyMatches'])
        self.assertFalse(result['valid'])
        self.assertEqual(result['bodyChars'], 2)

    def test_guest_request_bytes(self):
        producer, separator, consumer = GUEST_REQUEST.partition(' | ')
        self.assertEqual(separator, ' | ')
        self.assertEqual(consumer, 'toybox nc -w 5 -W 5 -q 5 127.0.0.1 8765')
        result = subprocess.run(['sh', '-c', producer], capture_output=True, check=True, timeout=5)
        self.assertEqual(result.stdout, b'GET /probe HTTP/1.0\r\nHost: localhost\r\n\r\n')

    def test_guest_request_uses_no_host_stdin(self):
        with patch('probe.adb', return_value='response') as invoke:
            self.assertEqual(guest_http_request(), 'response')
            invoke.assert_called_once_with('shell', '-T', '-n', GUEST_REQUEST, timeout=15)

    def test_mapping_readback(self):
        good = 'emulator-5554 tcp:8765 tcp:8765\n'
        self.assertTrue(mapping_verified(good))
        for raw in ('', good + good, good + 'other tcp:8765 tcp:9999\n',
                    'emulator-5554 tcp:8765 tcp:9999\n', 'tcp:8765 tcp:8765'):
            self.assertFalse(mapping_verified(raw))

    def test_reverse_fixture_real_loopback(self):
        def fake_adb(*args):
            return 'emulator-5554 tcp:8765 tcp:8765\n' if args == ('reverse', '--list') else ''
        def fake_guest():
            with socket.create_connection(('127.0.0.1', 8765), timeout=5) as conn:
                conn.sendall(b'GET /probe HTTP/1.0\r\nHost: localhost\r\n\r\n')
                chunks = []
                while chunk := conn.recv(4096):
                    chunks.append(chunk)
                return b''.join(chunks).decode('ascii').replace('\r', '')
        report = {}
        with patch('probe.adb', side_effect=fake_adb), patch('probe.guest_http_request', side_effect=fake_guest):
            reverse_fixture(report)
        e = report['reverseEvidence']
        self.assertTrue(e['hostControlPassed'] and e['mappingReadbackVerified'] and e['response']['valid'])
        self.assertEqual(e['serverAcceptedSocketsAfterHostControl'], 1)
        self.assertTrue(e['serverSawGet'] and e['serverWroteBody'])

    def test_reverse_fixture_no_connection(self):
        def fake_adb(*args):
            return 'emulator-5554 tcp:8765 tcp:8765\n' if args == ('reverse', '--list') else ''
        report = {}
        with patch('probe.adb', side_effect=fake_adb), patch('probe.guest_http_request', return_value=''):
            with self.assertRaisesRegex(RuntimeError, 'fixture mismatch'):
                reverse_fixture(report)
        e = report['reverseEvidence']
        self.assertTrue(e['hostControlPassed'])
        self.assertEqual(e['serverAcceptedSocketsAfterHostControl'], 0)
        self.assertFalse(e['serverSawGet'])

    def test_http(self):
        self.assertTrue(http_valid('HTTP/1.0 200 OK\nContent-Length: 3\n\nabc', 'abc'))
        self.assertFalse(http_valid('HTTP/1.0 404 Not Found\n\nabc', 'abc'))
        self.assertFalse(http_valid('HTTP/1.0 200 OK\n\nab', 'abc'))


if __name__ == '__main__': unittest.main()
