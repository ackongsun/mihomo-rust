#!/usr/bin/env python3
"""One-attempt IP-SUFFIX routing acceptance using owned loopback endpoints.

Requested public/documentation IPs are metadata sent to local marker proxies,
never dial targets. One separate DIRECT test dials an owned IPv6 loopback echo.
An independent fixed-Go baseline is required before paired Rust acceptance.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading

import dns_interop as dns
import geoip_interop as geo
import rule_provider_interop as providers
import udp_interop as udp
from controller_interop import expect_status, fixture_environment, request
from go_loopback import GoLoopbackBridge
from tcp_interop import (Candidate, EchoEndpoint, binary_path, connect, emit,
                         exact, remaining, request_tunnel, require, socks_address)

CONTRACT_VERSION = 'ip-suffix-v2-owned-loopback'
GO_REVISION = 'ac017cdd246ce8bd547653d927e7bf77d7ee73d5'
GO_SHA256 = 'a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e'
OWNED_IPV6_DIRECT_RULE = 'IP-SUFFIX,ffff:ffff:ffff:fffe::1/65,DIRECT'
ERRORS = (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException,
          subprocess.SubprocessError)


def file_sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def scenario(name, rule, host='127.0.0.1', expected='HIT', protocol='socks5', *,
             dns_queries=0, catalog=None, rules=None):
    return {'name': name, 'rules': rules or [rule], 'host': host,
            'expected': expected, 'protocol': protocol, 'dns_queries': dns_queries,
            'providers': catalog or {}}


def scenarios():
    rows = [
        scenario('v4/hostbits', 'IP-SUFFIX,203.0.113.1/8,HIT', protocol='http'),
        scenario('v4/zero', 'IP-SUFFIX,203.0.113.7/0,HIT'),
        scenario('v4/full-hit', 'IP-SUFFIX,127.0.0.1/32,HIT'),
        scenario('v4/full-miss', 'IP-SUFFIX,203.0.113.1/32,HIT', expected='MISS'),
        scenario('v4/nonbyte-hit', 'IP-SUFFIX,203.0.2.1/9,HIT'),
        scenario('v4/nonbyte-miss', 'IP-SUFFIX,203.0.1.1/9,HIT', expected='MISS'),
        scenario('v4/high-bit-ignored', 'IP-SUFFIX,255.0.0.1/31,HIT'),
        scenario('v4/family-miss', 'IP-SUFFIX,::1/0,HIT', expected='MISS'),
        scenario('v6/zero', 'IP-SUFFIX,2001:db8::7/0,HIT', host='::1'),
        scenario('v6/full-hit', 'IP-SUFFIX,::1/128,HIT', host='::1'),
        scenario('v6/full-miss', 'IP-SUFFIX,::2/128,HIT', host='::1', expected='MISS'),
        scenario('v6/nonbyte-hit', 'IP-SUFFIX,ffff:ffff:ffff:fffe::1/65,HIT', host='::1'),
        scenario('v6/nonbyte-miss', 'IP-SUFFIX,ffff:ffff:ffff:ffff::1/65,HIT', host='::1', expected='MISS'),
        scenario('v6/family-miss', 'IP-SUFFIX,0.0.0.1/0,HIT', host='::1', expected='MISS'),
        scenario('source/alias', 'SRC-IP-SUFFIX,127.0.0.1/32,HIT',
                 host='source-alias.suffix.test', protocol='http'),
        scenario('source/modifier', 'IP-SUFFIX,127.0.0.1/32,HIT,src,no-resolve',
                 host='source-modifier.suffix.test'),
        scenario('dns/resolve', 'IP-SUFFIX,127.0.0.1/32,HIT', host='resolved.suffix.test', dns_queries=1),
        scenario('dns/no-resolve', 'IP-SUFFIX,127.0.0.1/32,HIT,no-resolve',
                 host='unresolved.suffix.test', expected='MISS'),
        scenario('dns/early', '', host='early.suffix.test',
                 rules=['DOMAIN,early.suffix.test,HIT', 'IP-SUFFIX,127.0.0.1/32,HIT']),
    ]
    for name, inner, modifier, host, expected, queried, protocol in [
        ('basic', 'IP-SUFFIX,203.0.113.1/8', '', '127.0.0.1', 'HIT', 0, 'udp'),
        ('inner-source', 'SRC-IP-SUFFIX,127.0.0.1/32', '', 'inner-source.suffix.test', 'HIT', 0, 'socks5'),
        ('source-swap', 'IP-SUFFIX,127.0.0.1/32', ',src', 'swap.suffix.test', 'HIT', 0, 'http'),
        ('no-resolve', 'IP-SUFFIX,127.0.0.1/32', ',no-resolve', 'provider-unresolved.suffix.test', 'MISS', 0, 'socks5'),
    ]:
        rows.append(scenario('classical/' + name, 'RULE-SET,p,HIT' + modifier,
                             host=host, expected=expected, protocol=protocol, dns_queries=queried,
                             catalog={'p': {'type': 'inline', 'behavior': 'classical', 'payload': [inner]}}))
    rows.append(scenario('udp/nonbyte', 'IP-SUFFIX,203.0.2.1/9,HIT', protocol='udp'))
    return rows


def negatives():
    return {'bad-v4-width': 'IP-SUFFIX,127.0.0.1/33,HIT',
            'bad-v6-width': 'SRC-IP-SUFFIX,::1/129,HIT',
            'missing-width': 'IP-SUFFIX,127.0.0.1,HIT',
            'zone': 'IP-SUFFIX,fe80::1%lo/64,HIT'}


def policies():
    return {'duplicate-src': 'IP-SUFFIX,127.0.0.1/32,HIT,src,src',
            'unknown-option': 'IP-SUFFIX,127.0.0.1/32,HIT,unknown',
            'duplicate-no-resolve': 'IP-SUFFIX,127.0.0.1/32,HIT,no-resolve,no-resolve'}


def planned_labels():
    return {row['name'] for row in scenarios()} | {'api/identities', 'ipv6/owned-direct'}


def oracle_digest():
    helpers = ['tcp_interop.py', 'controller_interop.py', 'go_loopback.py',
               'dns_interop.py', 'geoip_interop.py', 'rule_provider_interop.py', 'udp_interop.py']
    descriptor = {'version': CONTRACT_VERSION, 'scenarios': scenarios(), 'negative': negatives(),
                  'owned_ipv6_direct_rule': OWNED_IPV6_DIRECT_RULE,
                  'rust_policies': policies(), 'labels': sorted(planned_labels()),
                  'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  'helper_sha256': {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                    for name in helpers}}
    return hashlib.sha256(json.dumps(descriptor, sort_keys=True).encode()).hexdigest()


def configuration(upstream, disabled, sinks, row):
    value = providers.configuration(upstream, disabled, row['providers'], row['rules'] + ['MATCH,MISS'])
    value['find-process-mode'] = 'off'
    value['proxies'] = [{'name': name, 'type': 'socks5', 'server': '127.0.0.1',
                         'port': port, 'udp': True} for name, port in sinks.items()]
    return value


@contextmanager
def session(engine, binary, config):
    # Candidate's native Go post-up hook establishes actual data-plane readiness.
    # /version alone is insufficient while providers/profile initialize.
    candidate = Candidate(engine, binary, config['mixed-port'], json.dumps(config), go_ready=engine == 'go')
    candidate.api = int(config['external-controller'].rsplit(':', 1)[1])
    with candidate:
        # Candidate consumes JSON text during startup; provider readiness then
        # needs the decoded listener address, as with ProviderCandidate.
        candidate.config = config
        providers.ready(candidate, {name: len(value['payload']) for name, value in config['rule-providers'].items()})
        with GoLoopbackBridge(config['mixed-port']) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


def route(candidate, row):
    marker = row['expected'].encode('ascii')
    if row['protocol'] == 'udp':
        with udp.Association(candidate.tunnel_port) as association:
            association.send(udp.datagram(row['host'], 5353, b'one-ip-suffix-probe'))
            value = association.receive()
            require(value == (str(ipaddress.ip_address(row['host'])), 5353, marker),
                    'UDP selected wrong marker or changed target')
    else:
        with connect(candidate.tunnel_port) as stream:
            result = request_tunnel(stream, row['protocol'], row['host'], 443, b'', half_close=False)
            require(result['accepted'], 'marker route tunnel was rejected')
            require(remaining(stream, allow_reset=True) == marker, 'TCP selected wrong marker')
    return {'marker': row['expected'], 'protocol': row['protocol'], 'functional_requests': 1}


class HoldingSink:
    """One connection, one worker, for observing a live controller identity."""
    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.stopped = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.serve, name='ip-suffix-held-origin')
        self.thread.start()
        return self

    def serve(self):
        try:
            while not self.stopped.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    stream.settimeout(2)
                    require(exact(stream, 3) == b'\x05\x01\x00', 'held proxy greeting differs')
                    stream.sendall(b'\x05\x00')
                    header = exact(stream, 4)
                    require(header[:3] == b'\x05\x01\x00', 'held proxy request differs')
                    geo.read_address(stream, header[3])
                    stream.sendall(b'\x05\x00\x00' + socks_address('127.0.0.1', self.port) + b'HELD')
                    while not self.stopped.is_set():
                        readable, _, _ = select.select([stream], [], [], .1)
                        if readable:
                            require(stream.recv(1) == b'', 'held fixture received unexpected payload')
                            return
                return
        except BaseException as error:
            if not self.stopped.is_set():
                self.error = type(error).__name__

    def __exit__(self, *_):
        self.stopped.set()
        self.thread.join(3)
        self.listener.close()
        require(not self.thread.is_alive() and self.error is None, 'held origin failed to stop cleanly')


def api_identities(engine, binary, upstream, disabled, sinks):
    payload = '203.0.113.1/8'
    row = scenario('api', 'IP-SUFFIX,' + payload + ',HIT')
    with HoldingSink() as held:
        config = configuration(upstream, disabled, {**sinks, 'HIT': held.port}, row)
        config['rules'].insert(1, 'SRC-IP-SUFFIX,127.0.0.1/32,MISS')
        with session(engine, binary, config) as candidate:
            rules = expect_status(request(candidate.api, 'GET', '/rules'), 200).json()['rules']
            for index, kind, expected in [(0, 'IPSuffix', payload), (1, 'SrcIPSuffix', '127.0.0.1/32')]:
                require(rules[index]['index'] == index and rules[index]['type'] == kind
                        and rules[index]['payload'] == expected, 'rule inventory normalized away original suffix')
            with connect(candidate.tunnel_port) as stream:
                reply = request_tunnel(stream, 'socks5', '127.0.0.1', 443, b'', half_close=False)
                require(reply['accepted'] and exact(stream, 4) == b'HELD', 'held route did not establish')
                values = expect_status(request(candidate.api, 'GET', '/connections'), 200).json()['connections']
                matches = [value for value in values if value['metadata']['destinationPort'] == '443']
                require(len(matches) == 1 and matches[0]['rule'] == 'IPSuffix'
                        and matches[0]['rulePayload'] == payload, 'live connection rule identity differs')
    return {'rule_types': ['IPSuffix', 'SrcIPSuffix'], 'payload': payload, 'live_connections': 1}


class Ipv6Echo(EchoEndpoint):
    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            self.listener.bind(('::1', 0))
            self.listener.listen(1)
            self.listener.settimeout(.1)
            self.port = self.listener.getsockname()[1]
            self.stopped = threading.Event()
            self.thread = threading.Thread(target=self.serve, name='ip-suffix-ipv6-origin')
            self.thread.start()
            return self
        except BaseException:
            self.listener.close()
            raise


def ipv6_direct(engine, binary, upstream, disabled, sinks):
    with Ipv6Echo() as origin:
        row = scenario('ipv6', OWNED_IPV6_DIRECT_RULE, host='::1')
        config = configuration(upstream, disabled, sinks, row)
        config['ipv6'] = True
        with session(engine, binary, config) as candidate:
            with connect(candidate.tunnel_port) as stream:
                result = request_tunnel(stream, 'socks5', '::1', origin.port, b'owned-ipv6', half_close=True)
                require(result['accepted'] and remaining(stream) == b'echo:owned-ipv6', 'owned IPv6 DIRECT path failed')
    return {'dialed': '::1', 'owned_origin': True, 'functional_requests': 1}


def reject_configuration(binary, directory, config):
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'config.yaml').write_text(json.dumps(config))
    with (directory / 'startup.log').open('wb') as output:
        result = subprocess.run([str(binary), '-d', str(directory), '-t'], cwd=directory,
                                env=fixture_environment(), stdin=subprocess.DEVNULL,
                                stdout=output, stderr=output, timeout=15, check=False)
    require(result.returncode == 1, 'invalid rule must exit normally with status one')
    return {'exit_code': 1, 'functional_queries': 0}


class Suite:
    def __init__(self):
        self.results, self.evidence, self.lifecycle_failures = {}, {}, {}

    def case(self, engine, label, operation, category='common'):
        key = category + '/' + label
        try:
            value = operation()
        except ERRORS as error:
            value, passed = {'failure_type': type(error).__name__}, False
            if isinstance(error, AssertionError):
                value['assertion'] = repr(str(error)[:256])
        else:
            passed = True
        self.results.setdefault(engine, {})[key] = passed
        self.evidence.setdefault(engine, {})[key] = value
        emit('PASS' if passed else 'FAIL', engine=engine, case=label, category=category, evidence=value)

    def summary(self, *, go_only):
        value = empty_summary(go_only=go_only)
        value.update(results=self.results, case_evidence=self.evidence, lifecycle_failures=self.lifecycle_failures)
        engines = ('go',) if go_only else ('go', 'rust')
        for category, labels, stem in [('common', planned_labels(), 'strict_common'),
                                       ('negative', set(negatives()), 'negative_configuration_common')]:
            paired = 0 if go_only else sum(all(self.results.get(engine, {}).get(category + '/' + label) is True
                                               for engine in engines) for label in labels)
            value[stem + '_passed'] = paired
            value[stem + '_failed'] = 0 if go_only else len(labels) - paired
        value['go_observed_failed'] = sum(self.results.get('go', {}).get('common/' + label) is not True
                                         for label in planned_labels())
        value['go_negative_configuration_failed'] = sum(self.results.get('go', {}).get('negative/' + label) is not True
                                                       for label in negatives())
        value['rust_policy_passed'] = sum(self.results.get('rust', {}).get('rust-policy/' + label) is True
                                          for label in policies())
        value['rust_policy_failed'] = 0 if go_only else len(policies()) - value['rust_policy_passed']
        value['per_engine_strict_passed'] = sum(self.results.get(engine, {}).get('common/' + label) is True
                                                for engine in engines for label in planned_labels())
        return value


def empty_summary(*, go_only):
    return {'contract_version': CONTRACT_VERSION, 'oracle_sha256': oracle_digest(),
            'fixed_go_revision': GO_REVISION, 'go_only': go_only, 'full_matrix_executed': True,
            'planned_common_labels': sorted(planned_labels()), 'planned_negative_labels': sorted(negatives()),
            'rust_policy_labels': sorted(policies()), 'results': {}, 'lifecycle_failures': {}}


def validate_baseline(value):
    expected = empty_summary(go_only=True)
    for field in expected.keys() - {'results'}:
        require(value.get(field) == expected[field], 'Go baseline contract, oracle or execution status differs')
    require(value.get('binary_sha256', {}).get('go') == GO_SHA256, 'Go baseline binary identity differs')
    labels = {'common/' + name for name in planned_labels()} | {'negative/' + name for name in negatives()}
    results = value.get('results', {}).get('go', {})
    require(set(results) == labels and all(passed is True for passed in results.values()),
            'Go baseline lacks successful full matrix results')


def exit_status(value):
    return int(any(value.get(key) for key in ['strict_common_failed', 'go_observed_failed',
        'negative_configuration_common_failed', 'go_negative_configuration_failed', 'rust_policy_failed',
        'lifecycle_failures']))


def run_engine(suite, engine, binary, root):
    with dns.Upstream() as upstream, geo.RouteSink(b'HIT') as hit, geo.RouteSink(b'MISS') as miss, socket.socket() as disabled:
        disabled.bind(('127.0.0.1', 0))
        port, sinks = disabled.getsockname()[1], {'HIT': hit.port, 'MISS': miss.port}
        for row in scenarios():
            def operation(row=row):
                config = configuration(upstream, port, sinks, row)
                with session(engine, binary, config) as candidate:
                    before, total = upstream.count(row['host']), len(upstream.records)
                    evidence = route(candidate, row)
                    count = upstream.count(row['host']) - before
                    require(count == row['dns_queries'] and len(upstream.records) - total == count,
                            'routing leaked, omitted, duplicated or changed DNS queries')
                    return {**evidence, 'dns_queries': count}
            suite.case(engine, row['name'], operation)
        suite.case(engine, 'api/identities', lambda: api_identities(engine, binary, upstream, port, sinks))
        suite.case(engine, 'ipv6/owned-direct', lambda: ipv6_direct(engine, binary, upstream, port, sinks))
        for category, entries in [('negative', negatives()), ('rust-policy', policies() if engine == 'rust' else {})]:
            for name, rule in entries.items():
                config = configuration(upstream, port, sinks, scenario(name, rule))
                suite.case(engine, name, lambda name=name, config=config:
                           reject_configuration(binary, root / category / name, config), category)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go-binary', required=True, type=binary_path)
    parser.add_argument('--rust-binary', type=binary_path)
    parser.add_argument('--go-only', action='store_true')
    parser.add_argument('--go-baseline', type=Path)
    parser.add_argument('--json-output', required=True, type=Path)
    args = parser.parse_args(argv)
    if args.go_only == (args.rust_binary is not None) or (args.go_baseline is None) != args.go_only:
        parser.error('supply --go-only, or --rust-binary with --go-baseline')
    if args.json_output.exists():
        parser.error('--json-output must be new')
    binaries = [('go', args.go_binary)] + ([] if args.go_only else [('rust', args.rust_binary)])
    identities = {engine: file_sha256(path) for engine, path in binaries}
    require(identities['go'] == GO_SHA256, 'supplied Go binary differs from pinned reference')
    if args.go_baseline is not None:
        require(args.go_baseline.stat().st_size <= 1024 * 1024, 'Go baseline exceeds fixture budget')
        validate_baseline(json.loads(args.go_baseline.read_text()))
    original_oracle, suite = oracle_digest(), Suite()
    emit('SCOPE', common_groups=len(planned_labels()), negatives=len(negatives()), rust_policies=len(policies()),
         actual_network='owned loopback only', requested_ips='marker metadata except owned ::1 origin', functional_retries=0)
    with tempfile.TemporaryDirectory(prefix='mihomo-ip-suffix-') as temporary:
        for engine, binary in binaries:
            try:
                run_engine(suite, engine, binary, Path(temporary) / engine)
            except ERRORS as error:
                suite.lifecycle_failures[engine] = type(error).__name__
                emit('FAIL', engine=engine, category='lifecycle', failure_type=type(error).__name__)
    summary = suite.summary(go_only=args.go_only)
    summary.update(binary_sha256=identities, go_baseline_verified=None if args.go_only else True,
                   synthetic_only=True, functional_retries=0, device_acceptance=False)
    require(oracle_digest() == original_oracle, 'oracle inputs changed during acceptance')
    for engine, binary in binaries:
        require(file_sha256(binary) == identities[engine], 'binary changed during acceptance')
    emit('SUMMARY', **summary)
    with args.json_output.open('x') as output:
        json.dump(summary, output, indent=2, sort_keys=True)
        output.write('\n')
    return exit_status(summary)


if __name__ == '__main__':
    raise SystemExit(main())
