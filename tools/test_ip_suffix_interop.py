import copy
import ipaddress
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import ip_suffix_interop as subject


class ContractTests(unittest.TestCase):
    @staticmethod
    def integer_suffix_matches(prefix, address):
        # ip_interface retains host bits; ip_network(strict=False) would erase
        # the very suffix bits under test. This is independent of tool routing.
        parsed = ipaddress.ip_interface(prefix)
        candidate = ipaddress.ip_address(address)
        mask = (1 << parsed.network.prefixlen) - 1
        return parsed.version == candidate.version and int(parsed.ip) & mask == int(candidate) & mask

    def test_matrix_has_unique_explicit_expected_routes_and_real_coverage(self):
        rows = subject.scenarios()
        self.assertEqual(len({row['name'] for row in rows}), len(rows))
        self.assertEqual(len(rows), 24)
        for row in rows:
            self.assertIn(row['expected'], ('HIT', 'MISS'))
            self.assertIn(row['protocol'], ('socks5', 'http', 'udp'))
            self.assertIn(row['dns_queries'], (0, 1))
        names = {row['name'] for row in rows}
        self.assertTrue({'v4/hostbits', 'v4/nonbyte-hit', 'v4/nonbyte-miss',
                         'v6/family-miss', 'source/alias', 'source/modifier',
                         'dns/resolve', 'dns/no-resolve', 'dns/early',
                         'classical/source-swap', 'classical/no-resolve'} <= names)
        self.assertEqual(subject.planned_labels(), names | {'api/identities', 'ipv6/owned-direct'})

    def test_configuration_uses_only_owned_network_endpoints_and_disables_download(self):
        with patch.object(subject.providers, 'free_port', side_effect=[12001, 12002, 12003]):
            value = subject.configuration(type('Dns', (), {'port': 12004})(), 12005,
                                          {'HIT': 12006, 'MISS': 12007}, subject.scenarios()[0])
        self.assertEqual(value['rules'][-1], 'MATCH,MISS')
        self.assertFalse(value['geo-auto-update'])
        self.assertFalse(value['dns']['use-hosts'])
        self.assertFalse(value['dns']['use-system-hosts'])
        self.assertEqual(value['dns']['nameserver'], ['127.0.0.1:12004'])
        self.assertTrue(all(node['server'] == '127.0.0.1' for node in value['proxies']))
        self.assertEqual(set(value['geox-url'].values()), {'http://127.0.0.1:12005/unused'})

    def test_classical_inner_source_and_outer_source_are_distinct(self):
        rows = {row['name']: row for row in subject.scenarios()}
        swapped = rows['classical/source-swap']
        self.assertEqual(swapped['rules'][0], 'RULE-SET,p,HIT,src')
        self.assertEqual(swapped['providers']['p']['payload'], ['IP-SUFFIX,127.0.0.1/32'])
        self.assertEqual(rows['classical/inner-source']['providers']['p']['payload'],
                         ['SRC-IP-SUFFIX,127.0.0.1/32'])
        self.assertEqual(swapped['dns_queries'], 0)

    def test_all_literal_scenarios_follow_independent_low_bit_integer_oracle(self):
        checked = set()
        for row in subject.scenarios():
            try:
                ipaddress.ip_address(row['host'])
            except ValueError:
                continue
            fields = row['rules'][0].split(',')
            if fields[0] == 'RULE-SET':
                fields = row['providers'][fields[1]]['payload'][0].split(',')
            self.assertIn(fields[0], ('IP-SUFFIX', 'SRC-IP-SUFFIX'))
            actual = self.integer_suffix_matches(fields[1], row['host'])
            self.assertEqual(actual, row['expected'] == 'HIT', row['name'])
            checked.add(row['name'])
        self.assertEqual(len(checked), 16)
        self.assertIn('v6/nonbyte-hit', checked)
        self.assertIn('v6/nonbyte-miss', checked)
        self.assertTrue(self.integer_suffix_matches('203.0.113.1/8', '127.0.0.1'))
        self.assertFalse(self.integer_suffix_matches('203.0.113.0/8', '127.0.0.1'))

    def test_ipv6_nonbyte_pair_and_direct_rule_have_independently_verified_suffixes(self):
        rows = {row['name']: row for row in subject.scenarios()}
        hit = rows['v6/nonbyte-hit']['rules'][0].split(',')[1]
        miss = rows['v6/nonbyte-miss']['rules'][0].split(',')[1]
        hit_ip = ipaddress.ip_interface(hit)
        miss_ip = ipaddress.ip_interface(miss)
        self.assertEqual(hit_ip.network.prefixlen, 65)
        self.assertEqual(miss_ip.network.prefixlen, 65)
        self.assertEqual(int(hit_ip.ip) ^ int(miss_ip.ip), 1 << 64)
        self.assertTrue(self.integer_suffix_matches(hit, '::1'))
        self.assertFalse(self.integer_suffix_matches(miss, '::1'))
        kind, direct, target = subject.OWNED_IPV6_DIRECT_RULE.split(',')
        self.assertEqual((kind, target), ('IP-SUFFIX', 'DIRECT'))
        self.assertTrue(self.integer_suffix_matches(direct, '::1'))

    def test_session_calls_real_provider_readiness_with_decoded_configuration(self):
        config = {'mixed-port': 13001, 'external-controller': '127.0.0.1:13002',
                  'rule-providers': {'p': {'payload': ['IP-SUFFIX,127.0.0.1/8']}}}
        candidate = MagicMock()
        candidate.process.poll.return_value = None

        def construct(engine, binary, port, text, **options):
            self.assertEqual((engine, binary, port), ('go', Path('/unused'), 13001))
            self.assertEqual(json.loads(text), config)
            self.assertTrue(options['go_ready'])
            candidate.config = text
            return candidate

        def enter():
            self.assertIsInstance(candidate.config, str)
            return candidate

        candidate.__enter__.side_effect = enter
        metadata = {'name': 'p', 'type': 'Rule', 'behavior': 'Classical',
                    'vehicleType': 'Inline', 'ruleCount': 1,
                    'updatedAt': '2026-11-14T00:00:00Z'}
        with patch.object(subject, 'Candidate', side_effect=construct), \
             patch.object(subject.providers, 'get', return_value={'providers': {'p': metadata}}) as get, \
             patch.object(subject.providers.socket, 'create_connection') as probe, \
             patch.object(subject, 'GoLoopbackBridge') as bridge:
            bridge.return_value.__enter__.return_value = SimpleNamespace(port=13003)
            with subject.session('go', Path('/unused'), config) as running:
                self.assertIs(running, candidate)
                self.assertIs(running.config, config)
                self.assertEqual(running.tunnel_port, 13003)
            get.assert_called_once_with(13002, '/providers/rules')
            probe.assert_called_once_with(('127.0.0.1', 13001), timeout=.1)
            bridge.assert_called_once_with(13001)
        candidate.__exit__.assert_called_once()

    def test_negative_prefixes_and_stricter_rust_parameters_are_separate(self):
        self.assertEqual(len(subject.negatives()), 4)
        self.assertEqual(len(subject.policies()), 3)
        self.assertTrue(all('IP-SUFFIX' in rule for rule in subject.negatives().values()))
        self.assertEqual(set(subject.negatives()) & set(subject.policies()), set())

    def test_baseline_rejects_missing_false_extra_or_changed_contract(self):
        baseline = subject.empty_summary(go_only=True)
        baseline['results'] = {'go': {'common/' + label: True for label in subject.planned_labels()}}
        baseline['results']['go'].update({'negative/' + label: True for label in subject.negatives()})
        baseline['binary_sha256'] = {'go': subject.GO_SHA256}
        subject.validate_baseline(baseline)
        for field, value in [('oracle_sha256', 'changed'), ('full_matrix_executed', False),
                             ('contract_version', 'changed'), ('lifecycle_failures', {'go': 'failure'})]:
            changed = copy.deepcopy(baseline)
            changed[field] = value
            with self.assertRaises(AssertionError):
                subject.validate_baseline(changed)
        for mutation in ('missing', 'false', 'extra'):
            changed = copy.deepcopy(baseline)
            key = sorted(changed['results']['go'])[0]
            if mutation == 'missing':
                del changed['results']['go'][key]
            elif mutation == 'false':
                changed['results']['go'][key] = False
            else:
                changed['results']['go']['common/not-planned'] = True
            with self.assertRaises(AssertionError):
                subject.validate_baseline(changed)

    def test_missing_rust_policy_is_not_counted_as_success(self):
        suite = subject.Suite()
        suite.results = {engine: {'common/' + label: True for label in subject.planned_labels()}
                         for engine in ('go', 'rust')}
        for engine in suite.results:
            suite.results[engine].update({'negative/' + label: True for label in subject.negatives()})
        summary = suite.summary(go_only=False)
        self.assertEqual(summary['strict_common_passed'], len(subject.planned_labels()))
        self.assertEqual(summary['rust_policy_failed'], len(subject.policies()))
        self.assertEqual(subject.exit_status(summary), 1)
        suite.results['rust'].update({'rust-policy/' + label: True for label in subject.policies()})
        self.assertEqual(subject.exit_status(suite.summary(go_only=False)), 0)

    def test_rejection_requires_normal_exit_one_and_keeps_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch.object(subject.subprocess, 'run') as run:
                run.return_value.returncode = 0
                with self.assertRaises(AssertionError):
                    subject.reject_configuration(Path('/unused'), directory / 'bad', {})
                run.return_value.returncode = 1
                self.assertEqual(subject.reject_configuration(Path('/unused'), directory / 'good', {}),
                                 {'exit_code': 1, 'functional_queries': 0})
                self.assertEqual(json.loads((directory / 'good/config.yaml').read_text()), {})
                self.assertEqual(run.call_args.args[0][-1], '-t')

    def test_ipv6_fixture_failure_is_a_failure_not_a_skip(self):
        suite = subject.Suite()
        with patch.object(subject, 'emit'):
            suite.case('go', 'ipv6/owned-direct', lambda: (_ for _ in ()).throw(OSError('disabled')))
        self.assertFalse(suite.results['go']['common/ipv6/owned-direct'])
        self.assertEqual(subject.exit_status(suite.summary(go_only=True)), 1)


if __name__ == '__main__':
    unittest.main()
