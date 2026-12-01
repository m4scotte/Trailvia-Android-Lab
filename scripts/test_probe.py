import unittest
from probe import busy, counters, network_empty, http_valid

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
    def test_http(self):
        self.assertTrue(http_valid('HTTP/1.0 200 OK\nContent-Length: 3\n\nabc', 'abc'))
        self.assertFalse(http_valid('HTTP/1.0 404 Not Found\n\nabc', 'abc'))
        self.assertFalse(http_valid('HTTP/1.0 200 OK\n\nab', 'abc'))


if __name__ == '__main__': unittest.main()
