"""Hourly refresh of the Tor and proxy lists, on top of the last published build.

    python -m intel.refresh --previous <checkout of the lists branch> --out dist --state state

Tor exits and open proxies change by the hour: a proxy list names the proxies that answered in its last check, and a
bot tool loads it again before an attack. The daily build (intel/build.py) only sees the proxies that happen to be listed
at its moment. The refresh fetches only the Tor and proxy sources, applies the same rules and histories as the daily
build (two maintainers per proxy, 7 days; Tor exits 3 days), copies every other list unchanged after checking its
sha256, and signs a new manifest. `as_of` moves, because Connection Guard rejects a changed manifest with an older or
equal `as_of`; `full_build_at` keeps the time of the daily build. A refresh never extends the life of the other lists by
more than FULL_BUILD_MAX_AGE_HOURS: without a daily build in that time it stops, and the plugins' max-age check applies.
"""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import shutil

from . import build
from .model import ADDITIONAL, PROXY, TOR
from .sources import SOURCES

REFRESHED = (TOR, PROXY)
FULL_BUILD_MAX_AGE_HOURS = 48


def _time(text):
    return datetime.datetime.fromisoformat(text.replace('Z', '+00:00'))


def _networks(path):
    nets = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                nets.append(ipaddress.ip_network(line, strict=False))
    return nets


def _list_entry(name, body, networks):
    return dict(file=name, sha256=hashlib.sha256(body).hexdigest(), bytes=len(body), networks=len(networks),
                addresses=build.addresses(networks))


def refresh(out, previous_dir, state=None, sources=None, key_pem=None, now=None, force=False):
    with open(os.path.join(previous_dir, 'manifest.json')) as f:
        previous = json.load(f)
    if previous.get('evaluation_only') is not False or set(previous.get('lists', {})) != set(build.CATEGORIES):
        raise SystemExit('previous manifest must be a published manifest with all four lists')
    now = now or datetime.datetime.now(datetime.timezone.utc)
    full_build_at = previous.get('full_build_at') or previous['as_of']
    age = now - _time(full_build_at)
    if age > datetime.timedelta(hours=FULL_BUILD_MAX_AGE_HOURS):
        raise SystemExit(f'the last daily build is from {full_build_at}, more than {FULL_BUILD_MAX_AGE_HOURS} hours ago; '
                         'a refresh would make its lists look fresh')
    as_of = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    if _time(as_of) <= _time(previous['as_of']):
        raise SystemExit(f'as_of {as_of} is not after the published {previous["as_of"]}; the plugin would reject it')

    # Every list that is not refreshed is copied, and only if it is exactly the file the signed manifest names.
    published = {**previous['lists'], **previous.get('additional_lists', {})}
    os.makedirs(out, exist_ok=True)
    for category, meta in published.items():
        if category in REFRESHED:
            continue
        with open(os.path.join(previous_dir, meta['file']), 'rb') as f:
            body = f.read()
        if hashlib.sha256(body).hexdigest() != meta['sha256']:
            raise SystemExit(f'{meta["file"]} does not match the published manifest')
        if os.path.abspath(previous_dir) != os.path.abspath(out):
            shutil.copyfile(os.path.join(previous_dir, meta['file']), os.path.join(out, meta['file']))

    sources = [s for s in (sources or SOURCES) if s.redistribute and s.category in REFRESHED]
    entries, report = build.collect(sources)
    state = state or 'state'
    os.makedirs(state, exist_ok=True)
    # As in the daily build, except that "listed now" covers only the refreshed sources: a former Tor exit that a VPN
    # operator lists by now stays on the Tor list until the next daily build or its 3 days are over.
    entries, tor_kept = build.with_history(entries, os.path.join(state, 'tor-history.json'), now, TOR, build.TOR_HISTORY_DAYS)
    tor_nets = [e.network for e in entries if e.category == TOR]
    tor = sorted(ipaddress.collapse_addresses(n for n in tor_nets if n.version == 4)) + \
        sorted(ipaddress.collapse_addresses(n for n in tor_nets if n.version == 6))
    relay = _networks(os.path.join(previous_dir, previous['lists']['RELAY']['file']))
    groups = {s.id: s.group for s in sources if s.group}
    proxies, proxies_from_history = build.proxy_networks(entries, groups, relay, os.path.join(state, 'proxy-history.json'), now)

    warnings = build.check_shrink(previous, {TOR: len(tor)}, force)
    before = previous.get('additional_lists', {}).get(PROXY, {}).get('networks')
    if before and len(proxies) < before * (1 - build.SHRINK_ALARM):
        problem = f'{PROXY}: {before} -> {len(proxies)} networks'
        if not force:
            raise SystemExit(f'refusing to publish, lists shrank: {problem} (use --force after checking)')
        warnings.append(problem)

    manifest = json.loads(json.dumps(previous))
    manifest['as_of'] = as_of
    manifest['full_build_at'] = full_build_at
    fresh = {r['id']: r for r in build.listed_sources(report)}
    kept = [r for r in previous['sources'] if r['id'] not in fresh and r.get('category') not in REFRESHED]
    manifest['sources'] = kept + list(fresh.values())
    manifest['warnings'] = list(previous.get('warnings', [])) + warnings
    manifest['tor_addresses_from_history'] = tor_kept
    manifest['proxy'] = dict(previous.get('proxy', {}), addresses_from_history=proxies_from_history)
    manifest.setdefault('additional_lists', {}).pop(PROXY, None)
    for category, networks in ((TOR, tor), (PROXY, proxies)):
        if not networks and category in ADDITIONAL:
            continue
        body = build.render(category, networks, report, as_of)
        if len(body) > build.LIST_LIMIT:
            raise SystemExit(f'{category}: {len(body)} bytes exceeds the plugin limit of {build.LIST_LIMIT}')
        name = f'{category.lower()}.txt'
        with open(os.path.join(out, name), 'wb') as f:
            f.write(body)
        target = manifest['additional_lists'] if category in ADDITIONAL else manifest['lists']
        target[category] = _list_entry(name, body, networks)
    build.write_manifest(out, manifest, key_pem)
    return manifest


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument('--previous', required=True, help='directory with the published lists (a checkout of the lists branch)')
    p.add_argument('--out', default='dist')
    p.add_argument('--state', help='the daily build\'s state directory (default: state)')
    p.add_argument('--force', action='store_true', help='publish even if the Tor or proxy list shrank by more than 20 %%')
    a = p.parse_args(argv)
    m = refresh(a.out, a.previous, state=a.state, force=a.force)
    for r in m['sources']:
        if r.get('category') in REFRESHED:
            print(f"{r['status']:6} {r['id']:22} {r['entries']:>7}" + (f"  {r['error']}" if r.get('error') else ''))
    for category in REFRESHED:
        meta = m['lists'].get(category) or m['additional_lists'].get(category)
        if meta:
            print(f"{category:8} {meta['networks']:>7} networks {meta['addresses']:>14,} addresses {meta['bytes']/1e6:5.2f} MB")
    # Tor sources are kept by their history, proxy sources are optional: a failed one is reported, the lists still go out.
    for r in m['sources']:
        if r.get('category') in REFRESHED and r['status'] != 'ok':
            print(f"warning: source {r['id']} {r['status']}; its last addresses stay through the history")


if __name__ == '__main__':
    main()
