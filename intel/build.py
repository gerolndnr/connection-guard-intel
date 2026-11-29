"""Builds the lists: fetch every source, collapse per category, check against the previous build, write and sign.

    python -m intel.build --out dist            # published lists (only sources cleared for redistribution)
    python -m intel.build --out eval --all      # every source, for evaluation only; never published

Each list is the plugin's local list format (docs/LOCAL_DATA.md): one IP or CIDR per line, '#' comments.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
from itertools import chain
import json
import os
import re
import sys
import time

from .model import ADDITIONAL, BOOSTER, CATEGORIES, HOSTING, MOBILE, P2P, PROXY, RELAY, SHARED, TOR, VPN, Entry, fetch
from .sources import SOURCES
from . import paperstream

LIST_LIMIT = 4 * 1024 * 1024  # the plugin's bound for one decompressed list
ASN_SOURCE = re.compile(r'(asn|operator-asn|mobile-asn)-([0-9]+)$')
ASN_SOURCES = dict(url='https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}',
                   terms='RIPEstat announced prefixes; RIPE NCC terms, attribution. Network names: intel/sources.py.')


def asn_names(sources):
    """{asn: network name} for the RIPEstat ASN sources in this build."""
    from .sources import HOSTING_ASNS, MOBILE_ASNS, VPN_OPERATOR_ASNS
    known = {**MOBILE_ASNS, **HOSTING_ASNS, **VPN_OPERATOR_ASNS}
    return {m.group(2): known.get(int(m.group(2)), '') for m in (ASN_SOURCE.match(s.id) for s in sources) if m}


MANIFEST_LIMIT = 60_000       # the plugin rejects a manifest above 65,536 bytes; keep a margin
SHRINK_ALARM = 0.20


def collect(sources, attempts=3):
    """Fetches and parses every source; a failing source is reported, never silently dropped."""
    entries, report = [], []
    for s in sources:
        status, error, got = 'ok', None, []
        for attempt in range(attempts):
            try:
                got = s.parse(fetch(s.url, headers=s.headers))
                break
            except Exception as e:  # noqa: BLE001 - reported per source
                error = f'{type(e).__name__}: {str(e)[:160]}'
                time.sleep(2 * (attempt + 1))
        else:
            status = 'failed'
        if status == 'ok' and not got:
            status, error = 'empty', 'parsed no usable networks'
        entries += got
        report.append(dict(id=s.id, category=s.category, url=s.url, terms=s.terms, status=status, error=error, entries=len(got),
                           optional=s.optional))
    return entries, report


# Inference (evaluated 7 October 2026 by leaving each of the 14 operators out in turn; see README):
# a hosting /24 with a published VPN server, and a hosting /22 holding at least two such /24s.
MIN_HITS_24 = 1
MIN_24S_PER_22 = 2
# Whole hosting networks (ASNs) in which at least this many different VPN operators publish servers. None = off.
# These networks rent mostly to VPN services; their other customers are data-centre addresses too.
DENSE_ASN_MIN_OPERATORS = 4  # owner decision, 7 October 2026
# Reviewed exceptions: networks that may also serve business or consumer customers stay at the /24 rule.
DENSE_ASN_EXCLUDE = {133480}
# Sources that do not count as an operator for that rule: Nym's exit gateways are run by many independent node
# operators, so a few of them in a network say nothing about whom the network rents to (27 November 2026).
# ipapi-exits mixes many providers in one source; pia-seen is PIA again, already counted through `pia`.
DENSE_ASN_IGNORE_SOURCES = {'nym', 'ipapi-exits', 'pia-seen'}


class _Index:
    """Longest-prefix membership for IPv4 networks."""
    def __init__(self, networks):
        self.by_len = {}
        for n in networks:
            self.by_len.setdefault(n.prefixlen, set()).add(int(n.network_address))

    def __contains__(self, network):
        value, upto = int(network.network_address), network.prefixlen
        return any((value >> (32 - length) << (32 - length)) in starts for length, starts in self.by_len.items() if length <= upto)


def infer_vpn_prefixes(entries, min_hits=MIN_HITS_24, min_24s=MIN_24S_PER_22):
    """IPv4 /24s and /22s that VPN operators demonstrably use inside a data centre.

    Operators publish only some of their exits (Surfshark resolves a few addresses per cluster by DNS, PIA rotates
    inside its ranges) and rent neighbouring ranges. A /24 becomes VPN when at least `min_hits` published VPN server
    addresses lie in it, a /22 when at least `min_24s` such /24s lie in it, and only ever inside a published hosting
    range, so a consumer network is never inferred."""
    hosting = _Index(e.network for e in entries if e.category == HOSTING and e.network.version == 4)
    hits = {}
    for e in entries:
        if e.category == VPN and e.method == 'exact' and e.network.version == 4:
            hits.setdefault(e.network.supernet(new_prefix=24), {}).setdefault(e.network, e.source)
    out = []
    per22 = {}
    for p24, addrs in sorted(hits.items()):
        if len(addrs) >= min_hits and p24 in hosting:
            source = sorted(set(addrs.values()))[0] if len(set(addrs.values())) == 1 else 'several-operators'
            out.append(Entry(p24, VPN, source, 'prefix-inferred'))
            per22.setdefault(p24.supernet(new_prefix=22), []).append(p24)
    out += [Entry(p22, VPN, 'several-ranges', 'block-inferred') for p22, p24s in sorted(per22.items())
            if min_24s and len(p24s) >= min_24s and p22 in hosting]
    return out


def dense_hosting(entries, min_operators=DENSE_ASN_MIN_OPERATORS, exclude=DENSE_ASN_EXCLUDE):
    """Every prefix of a hosting ASN in which at least `min_operators` different VPN operators publish servers."""
    if not min_operators:
        return [], {}
    by_asn = {}
    for e in entries:
        if e.category == HOSTING and e.source.startswith('asn-') and e.network.version == 4:
            by_asn.setdefault(int(e.source[4:]), []).append(e.network)
    servers = [e for e in entries if e.category == VPN and e.method == 'exact' and e.network.version == 4
               and e.source not in DENSE_ASN_IGNORE_SOURCES]
    operators = {}
    for asn, prefixes in by_asn.items():
        index = _Index(prefixes)
        operators[asn] = sorted({e.source for e in servers if e.network in index})
    dense = {asn: ops for asn, ops in operators.items() if len(ops) >= min_operators and asn not in exclude}
    return [Entry(n, VPN, f'dense-asn-{asn}', 'vpn-dense-asn') for asn in dense for n in by_asn[asn]], dense


def lists(entries, dense_min=DENSE_ASN_MIN_OPERATORS):
    """Collapsed networks per category, IPv4 before IPv6, sorted."""
    entries = list(entries) + infer_vpn_prefixes(entries) + dense_hosting(entries, dense_min)[0]
    out = {}
    for category in CATEGORIES:
        nets = [e.network for e in entries if e.category == category]
        v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
        v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
        out[category] = sorted(v4) + sorted(v6)
    return out


LABELS = (BOOSTER, MOBILE, SHARED, P2P)


def label_lists(entries, result):
    """The label lists, collapsed. A shared exit inside a relay or mobile network is already explained by that list, and a
    P2P exit there is left out: blocking a carrier-grade NAT or relay address would hit many other players."""
    from .evaluate import Index
    out = {}
    for category in LABELS:
        nets = [e.network for e in entries if e.category == category]
        out[category] = sorted(ipaddress.collapse_addresses(n for n in nets if n.version == 4)) + \
            sorted(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    explained = Index(result[RELAY] + out[MOBILE])
    out[SHARED] = [n for n in out[SHARED] if str(n.network_address) not in explained]
    out[P2P] = [n for n in out[P2P] if str(n.network_address) not in explained]
    return out


def punch(networks, holes):
    """`networks` without the addresses in `holes`; a hole splits only the network that contains it."""
    index = {}
    for n in networks:
        index.setdefault((n.version, n.prefixlen), set()).add(n)
    for hole in holes:
        for length in range(hole.prefixlen + 1):
            outer = hole.supernet(new_prefix=length) if length < hole.prefixlen else hole
            if outer in index.get((hole.version, length), ()):
                index[(hole.version, length)].discard(outer)
                for piece in outer.address_exclude(hole) if outer != hole else ():
                    index.setdefault((piece.version, piece.prefixlen), set()).add(piece)
                break
    nets = [n for group in index.values() for n in group]
    return sorted(n for n in nets if n.version == 4) + sorted(n for n in nets if n.version == 6)


def without_boosters(entries, vpn):
    """Booster nodes are taken out of inferred VPN ranges: a player tunnels through them for a better ping, and the
    BOOSTER list lets the operator decide. A booster address that a VPN operator publishes as its own server stays."""
    from .evaluate import Index
    published = Index([e.network for e in entries if e.category == VPN and e.method == 'exact'])
    return punch(vpn, [e.network for e in entries if e.category == BOOSTER and str(e.network.network_address) not in published])


def render(category, networks, report, as_of):
    used = [r for r in report if r['category'] == category and r['status'] == 'ok']
    head = [f'# Connection Guard Intel Local: {category}', f'# as-of {as_of}', '# https://github.com/gerolndnr/connection-guard-intel',
            '# Sources:'] + [f'#   {r["id"]}: {r["url"]} ({r["terms"]})' for r in used]
    lines = [str(n) if n.prefixlen < n.max_prefixlen else str(n.network_address) for n in networks]
    return ('\n'.join(head + lines) + '\n').encode()


def addresses(networks):
    return sum(n.num_addresses for n in networks)


def check_shrink(previous, counts, force):
    """A category losing more than 20 % of its networks usually means a broken source, not a smaller internet."""
    problems = []
    for category, now in counts.items():
        before = (previous or {}).get('lists', {}).get(category, {}).get('networks')
        if before and now < before * (1 - SHRINK_ALARM):
            problems.append(f'{category}: {before} -> {now} networks')
    if problems and not force:
        raise SystemExit('refusing to publish, lists shrank: ' + '; '.join(problems) + ' (use --force after checking)')
    return problems


def sign(data, key_pem):
    """ECDSA P-256 over SHA-256 (verifiable by the Java 8 plugin without extra libraries)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = serialization.load_pem_private_key(key_pem.encode() if isinstance(key_pem, str) else key_pem, password=None)
    return base64.b64encode(key.sign(data, ec.ECDSA(hashes.SHA256()))).decode()


HISTORY_DAYS = 14
# Tor exits come and go as relays restart or change their exit policy; the bulk list names only the exits running at
# the moment of the fetch. An exit stays 3 days after it was last listed (owner decision, 7 October 2026).
TOR_HISTORY_DAYS = 3


def with_history(entries, path, now, category=VPN, days=HISTORY_DAYS):
    """Keeps published addresses of `category` for `days` after they were last seen.

    VPN: operators rotate addresses and DNS answers vary (Surfshark resolves a few addresses per cluster), so one fetch
    sees only part of a fleet. An address leaves the list 14 days after its operator stopped publishing it."""
    history = {}
    if os.path.exists(path):
        with open(path) as f:
            history = json.load(f)
    stamp = now.timestamp()
    for e in entries:
        if e.category == category and e.method in ('exact', 'v6-subnet'):
            history[str(e.network)] = dict(source=e.source, method=e.method, last_seen=stamp)
    history = {k: v for k, v in history.items() if stamp - v['last_seen'] <= days * 86400}
    current = {str(e.network) for e in entries}  # listed now in any category: the current listing wins
    old = [Entry(ipaddress.ip_network(k), category, v['source'], v['method']) for k, v in history.items() if k not in current]
    with open(path, 'w') as f:
        json.dump(history, f, sort_keys=True)
    return list(entries) + old, len(old)


# A failed source whose addresses a history keeps (published VPN servers 14 days, Tor exits 3 days) loses nothing at
# once, so it does not stop the lists. It raises an alert after ALERT_BUILDS failed builds in a row, well before its
# history runs out. Any other failed source (relay and hosting ranges, VPN operators' announced prefixes) would drop
# its networks from the lists, so the lists are not published.
ALERT_BUILDS = 3


def kept_by_history(r):
    return r['category'] in (VPN, TOR) and not r['id'].startswith('operator-asn-')


def failure_streaks(report, path):
    """Failed builds in a row per source, kept in the state; a source that answers again starts over."""
    streaks = {}
    if os.path.exists(path):
        with open(path) as f:
            streaks = json.load(f)
    streaks = {r['id']: streaks.get(r['id'], 0) + 1 for r in report if r['status'] != 'ok'}
    with open(path, 'w') as f:
        json.dump(streaks, f, sort_keys=True)
    return streaks


# Open proxies (evaluated 7 October 2026 on the benchmark's 692 addresses, see README): an address counts when lists of
# at least two different maintainers name it on the same day, and stays for 7 days after that. Proxies often sit on
# home connections whose address changes, so the history is half the VPN history. The signed feed supplements
# the result for that build only. An address inside a RELAY range is never listed.
PROXY_MIN_LISTS = 2
PROXY_HISTORY_DAYS = 7
PROXY_NETWORK_LIMIT = 100_000  # NetworkIndex.MAX_RECORDS in the plugin.


def proxy_networks(entries, groups, relay, path, now, supplemental=(), protected=()):
    """Collapsed proxy list and how many of its addresses come from the history only."""
    from .evaluate import Index
    seen = {}
    for e in entries:
        if e.category == PROXY:
            seen.setdefault(e.network, set()).add(groups.get(e.source, e.source))
    agreed = {n for n, g in seen.items() if len(g) >= PROXY_MIN_LISTS}
    history = {}
    if os.path.exists(path):
        with open(path) as f:
            history = json.load(f)
    stamp = now.timestamp()
    for n in agreed:
        history[str(n)] = stamp
    history = {k: v for k, v in history.items() if stamp - v <= PROXY_HISTORY_DAYS * 86400}
    with open(path, 'w') as f:
        json.dump(history, f, sort_keys=True)
    relay4 = _Index(n for n in relay if n.version == 4)
    relay6 = [n for n in relay if n.version == 6]
    protected = Index(protected)
    supplemental = (n for n in supplemental if n.network_address not in protected)
    keep = []
    for n in chain(map(ipaddress.ip_network, history), supplemental):
        if (n in relay4) if n.version == 4 else any(n.subnet_of(r) for r in relay6):
            continue
        keep.append(n)
    v4 = sorted(ipaddress.collapse_addresses(n for n in keep if n.version == 4))
    v6 = sorted(ipaddress.collapse_addresses(n for n in keep if n.version == 6))
    return v4 + v6, len(set(history) - {str(n) for n in agreed})


def build(out, include_all=False, force=False, sources=None, key_pem=None, now=None, state=None,
          dense_min=DENSE_ASN_MIN_OPERATORS, previous_manifest=None):
    previous = None
    baseline = previous_manifest if previous_manifest is not None else os.path.join(out, 'manifest.json')
    if previous_manifest is not None or os.path.exists(baseline):
        with open(baseline) as f:
            previous = json.load(f)
    if previous_manifest is not None:
        lists_meta = previous.get('lists') if isinstance(previous, dict) else None
        if (not isinstance(lists_meta, dict) or set(lists_meta) != set(CATEGORIES)
                or previous.get('evaluation_only') is not False
                or any(not isinstance(meta, dict) or type(meta.get('networks')) is not int or meta['networks'] < 0
                       for meta in lists_meta.values())):
            raise SystemExit('previous manifest must be a published manifest with all four network counts')

    use_builtin_sources = not sources
    sources = [s for s in (sources or SOURCES) if include_all or s.redistribute]
    now = now or datetime.datetime.now(datetime.timezone.utc)
    as_of = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    entries, report = collect(sources)
    os.makedirs(out, exist_ok=True)
    os.makedirs(state or 'state', exist_ok=True)
    entries, kept = with_history(entries, os.path.join(state or 'state', 'vpn-history.json'), now)
    entries, tor_kept = with_history(entries, os.path.join(state or 'state', 'tor-history.json'), now, TOR, TOR_HISTORY_DAYS)
    result = lists(entries, dense_min)
    result[VPN] = without_boosters(entries, result[VPN])
    _, dense = dense_hosting(entries, dense_min)
    counts = {c: len(n) for c, n in result.items()}
    warnings = check_shrink(previous, counts, force)
    labels_by_kind = label_lists(entries, result)
    supplemental = ()
    if use_builtin_sources:
        supplemental, source_report = paperstream.collect(now, fetch)
        report.append(source_report)
    groups = {s.id: s.group for s in sources if s.group}
    proxies, proxies_from_history = proxy_networks(
        entries, groups, result[RELAY], os.path.join(state or 'state', 'proxy-history.json'), now,
        supplemental, labels_by_kind[BOOSTER] + labels_by_kind[MOBILE])
    if len(proxies) > PROXY_NETWORK_LIMIT:
        raise SystemExit(f'{PROXY}: {len(proxies)} networks exceeds the plugin limit of {PROXY_NETWORK_LIMIT}')
    # Defaults (no error, not optional) are left out of each source's entry: the plugin reads at most 65,536 bytes.
    # RIPEstat ASN sources share one URL template and terms, given once under `asn_sources`.
    listed = [{k: v for k, v in r.items() if not (k == 'error' and v is None) and not (k == 'optional' and v is False)
               and not (k in ('url', 'terms') and ASN_SOURCE.match(r['id']))} for r in report]
    manifest = dict(schema=1, as_of=as_of, evaluation_only=include_all, sources=listed, warnings=warnings, lists={},
                    additional_lists={}, asn_sources=dict(ASN_SOURCES, names=asn_names(sources)),
                    proxy=dict(min_lists=PROXY_MIN_LISTS, history_days=PROXY_HISTORY_DAYS, addresses_from_history=proxies_from_history),
                    vpn_addresses_from_history=kept, history_days=HISTORY_DAYS,
                    tor_addresses_from_history=tor_kept, tor_history_days=TOR_HISTORY_DAYS,
                    inference=dict(min_hits_24=MIN_HITS_24, min_24s_per_22=MIN_24S_PER_22, dense_asn_min_operators=dense_min,
                                   dense_asns={str(k): v for k, v in sorted(dense.items())}))
    labels = [(c, n) for c, n in labels_by_kind.items() if n]
    for category, networks in list(result.items()) + ([(PROXY, proxies)] if proxies else []) + labels:
        body = render(category, networks, report, as_of)
        if len(body) > LIST_LIMIT:
            raise SystemExit(f'{category}: {len(body)} bytes exceeds the plugin limit of {LIST_LIMIT}')
        name = f'{category.lower()}.txt'
        with open(os.path.join(out, name), 'wb') as f:
            f.write(body)
        target = manifest['additional_lists'] if category in ADDITIONAL else manifest['lists']
        target[category] = dict(file=name, sha256=hashlib.sha256(body).hexdigest(), bytes=len(body),
                                networks=len(networks), addresses=addresses(networks))
    if set(manifest['lists']) != set(CATEGORIES):
        raise SystemExit(f'manifest lists must be exactly {CATEGORIES} for Connection Guard 0.6.0, got {sorted(manifest["lists"])}')
    # Compact: the plugin reads at most 65,536 bytes, and every source adds a report entry.
    data = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
    if len(data) > MANIFEST_LIMIT:
        raise SystemExit(f'manifest.json is {len(data)} bytes; Connection Guard rejects manifests above 65,536 (limit here {MANIFEST_LIMIT})')
    with open(os.path.join(out, 'manifest.json'), 'wb') as f:
        f.write(data)
    key_pem = key_pem or os.environ.get('INTEL_SIGNING_KEY')
    if key_pem:
        with open(os.path.join(out, 'manifest.json.sig'), 'w') as f:
            f.write(sign(data, key_pem) + '\n')
    return manifest


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument('--out', default='dist')
    p.add_argument('--previous-manifest', help='compare with this published manifest instead of the one in --out')
    p.add_argument('--all', action='store_true', help='include sources not cleared for redistribution (evaluation only)')
    p.add_argument('--state', help='directory for vpn-history.json, kept between builds and never published (default: state)')
    p.add_argument('--force', action='store_true', help='publish even if a list shrank by more than 20 %%')
    p.add_argument('--dense-asn', type=int, default=DENSE_ASN_MIN_OPERATORS,
                   help='mark whole hosting ASNs with at least this many VPN operators as VPN (default: %(default)s)')
    p.add_argument('--alerts', help='file for sources that kept failing; written after the lists, so they are still published')
    a = p.parse_args(argv)
    m = build(a.out, include_all=a.all, force=a.force, state=a.state, dense_min=a.dense_asn,
              previous_manifest=a.previous_manifest)
    for r in m['sources']:
        print(f"{r['status']:6} {r['id']:22} {r['entries']:>7}" + (f"  {r['error']}" if r.get('error') else ''))
    for c, l in {**m['lists'], **m.get('additional_lists', {})}.items():
        print(f"{c:8} {l['networks']:>7} networks {l['addresses']:>14,} addresses {l['bytes']/1e6:5.2f} MB")
    failed = [r for r in m['sources'] if r['status'] != 'ok']
    streaks = failure_streaks(m['sources'], os.path.join(a.state or 'state', 'source-failures.json'))
    alerts = []
    for r in failed:
        if r.get('optional'):
            print(f"warning: optional source {r['id']} {r['status']}; using the remaining sources and any retained history")
        elif kept_by_history(r):
            days = HISTORY_DAYS if r['category'] == VPN else TOR_HISTORY_DAYS
            print(f"warning: source {r['id']} {r['status']} ({streaks[r['id']]} builds in a row); its last addresses stay for {days} days")
            if streaks[r['id']] >= ALERT_BUILDS:
                alerts.append(f"{r['id']} {r['status']} in {streaks[r['id']]} builds in a row: {r.get('error')}")
    if any(not r.get('optional') and not kept_by_history(r) for r in failed):
        sys.exit(2)
    if a.alerts:
        with open(a.alerts, 'w') as f:
            f.writelines(line + '\n' for line in alerts)

if __name__ == '__main__':
    main()
