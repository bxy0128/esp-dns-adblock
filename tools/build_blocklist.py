#!/usr/bin/env python3
"""Preprocess hosts/domain blocklists into a sorted truncated-FNV-1a hash blob
for the ESP32-C3 ad-blocker. Hashes live in flash and are binary-searched on the
device, so no PSRAM is needed.

HASH_BYTES MUST match the firmware (src/main.cpp). 5 bytes (40-bit) keeps
~0 collisions up to ~500k domains while fitting half a million in <3 MB.

Usage: build_blocklist.py [out.bin] [src ...]
  src = local file or URL. With none given, downloads StevenBlack base +
  Hagezi Light + anti-AD (China) ~= 220k entries: blocks ads/trackers/malware
  internationally and the main Chinese ad networks, while leaving
  WhatsApp/Instagram/social/messaging working.

  For the aggressive "test the limits" build (~500k, also blocks social/messaging):
    build_blocklist.py blocklist.bin \\
      https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts \\
      https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt
"""
import re
import sys, os, math, time, urllib.request

HASH_BYTES = 5                          # 40-bit hashes -- must match firmware
MASK = (1 << (HASH_BYTES * 8)) - 1
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME  = 0x100000001b3
U64 = (1 << 64) - 1

# Daily driver that FITS alongside dual-OTA firmware slots (~250k domain budget):
# ads + trackers + malware, WhatsApp/social keep working. ~100k entries / 0.5 MB
# (Hagezi's wildcard lists drop subdomains the firmware's parent-matching already covers).
# Want more? swap light-onlydomains.txt -> pro-onlydomains.txt is 370k and ONLY fits the
# single-app (no-OTA) partition table.
DEFAULT_SOURCES = [
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',            # base: ads + malware
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt',  # Hagezi Light (wildcard = domain + subdomains)
    'https://anti-ad.net/domains.txt',                                             # anti-AD: China-focused ads/trackers
    'https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/ChineseFilter/sections/adservers.txt',  # AdGuard Chinese ad servers
    'https://raw.githubusercontent.com/banbendalao/ADgk/master/ADgk.txt',          # ADgk: Chinese app ad domains
    'https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockfilters.txt',  # aggregated CN+global ad/tracker rules
    'https://raw.githubusercontent.com/VeleSila/yhosts/master/hosts',             # yhosts: Chinese ads/tracking/malware
    'https://raw.githubusercontent.com/afwfv/DD-AD/main/rule/DD-AD.txt',           # DD-AD: Chinese ad domains
]

# ||domain^  or  @@||domain^  optionally followed by $modifiers
ADG = re.compile(r'^(@@)?\|\|([a-z0-9._-]+)\^?(\$.*)?$', re.I)

# $modifiers that do not narrow where a rule applies, so blocking the whole
# domain is equivalent or only slightly broader: third-party/3p (any ad-block
# rule for the domain), important, all. Scope-restricted modifiers are skipped
# instead — $domain=..., $script/$image/$popup (resource type), $badfilter,
# $dnstype=... would over-block shared CDNs (e.g. ||alicdn.com^$domain=...) if
# applied to the whole domain.
SCOPE_FREE_MODS = {'third-party', '3p', 'important', 'all'}

# Cosmetic/element-hiding rules apply a # directly after the domain:
#   domain##selector  domain#@#selector  domain#?#selector
#   domain#$#css      domain#$?#css     domain#%#scriptlet
# Hosts-file comments never put '#' against the domain (always after whitespace),
# so this catches every variant; a plain 'domain##...' check missed #$#/#$?# and
# let bare roots like baidu.com / bilibili.com into the blocklist.
COSMETIC = re.compile(r'^[^\s#]+#')

ALLOW_MISSING = False

def fnv(b: bytes) -> int:
    h = FNV_OFFSET
    for c in b:
        h = ((h ^ c) * FNV_PRIME) & U64
    return h & MASK                      # truncate to HASH_BYTES

def norm(d: str) -> str:
    d = d.strip().lower().lstrip('*').lstrip('.').rstrip('.')
    return d[4:] if d.startswith('www.') else d

# A name a client can actually query: at least one dot, labels 1-63 chars of
# letters/digits/_/-. Sources occasionally contain URL fragments ("emltrk.com/",
# "com/dc.gif?") or bare words ("pagead2") that would otherwise become dead
# hashes the device can never match.
DOMAIN_RE = re.compile(r'^(?=.{3,253}$)[a-z0-9_]([a-z0-9_-]{0,62})?(\.[a-z0-9_]([a-z0-9_-]{0,62})?)+$')

def valid_domain(d: str) -> bool:
    return bool(DOMAIN_RE.match(d))

def read_source(src: str) -> str:
    if os.path.exists(src):
        return open(src, errors='ignore').read()
    # Raw sources are frequently unreachable from mainland China (TLS resets,
    # GitHub raw blocked). Try the original, a GitHub mirror, and known
    # alternates, each a few times.
    urls = [src]
    if 'raw.githubusercontent.com' in src:
        urls.append('https://ghfast.top/' + src)
    if 'anti-ad.net/domains.txt' in src:
        urls += ['https://anti-ad.net/easylist.txt',
                 'https://ghfast.top/https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt']
    last = None
    for u in urls:
        for attempt in range(3):
            print(f'  downloading {u} ...', file=sys.stderr)
            try:
                return urllib.request.urlopen(u, timeout=90).read().decode('utf-8', 'ignore')
            except Exception as e:
                last = e
                time.sleep(1.5)
    raise last

def main():
    global ALLOW_MISSING
    args = [a for a in sys.argv[1:] if a != '--allow-missing']
    ALLOW_MISSING = '--allow-missing' in sys.argv[1:]
    out = args[0] if args else 'blocklist.bin'
    sources = args[1:] if len(args) > 1 else DEFAULT_SOURCES

    domains, allow = set(), set()
    skipped = 0
    for src in sources:
        try:
            data = read_source(src)
        except Exception as e:
            # Fail loudly: silently dropping a source shrinks the list without anyone noticing
            # (happened when Hagezi retired domains/light.txt). Pass --allow-missing to continue.
            print(f'  !! FAILED to read {src}: {e}', file=sys.stderr)
            if not ALLOW_MISSING: sys.exit(1)
            continue
        for line in data.splitlines():
            s = line.strip()
            if s.startswith(('||', '@@')):
                line = s                   # AdGuard/ABP syntax: never treat as hosts comment
            elif not s.startswith('#') and COSMETIC.match(s):
                skipped += 1; continue    # cosmetic rule (baidu.com##div.ad, baidu.com#$#...) —
                                          # the split('#') heuristic would add the bare domain
            else:
                line = s.split('#', 1)[0].strip()
            if not line or line[0] in '!/[':
                continue
            # AdGuard / ABP basic rules: ||example.com^  and allow rules @@||example.com^
            m = ADG.match(line)
            if m:
                if m.group(3):
                    mods = {x.strip().lower() for x in m.group(3)[1:].split(',') if x.strip()}
                    if m.group(1) or not mods or not mods <= SCOPE_FREE_MODS:
                        skipped += 1; continue    # scoped exception/rule -> can't express
                d = norm(m.group(2))
                if not valid_domain(d):
                    skipped += 1; continue
                (allow if m.group(1) else domains).add(d)
                continue
            if line.startswith(('||', '@@', '|')) or any(c in line for c in '^$*'):
                skipped += 1; continue    # other adblock syntax (regex, wildcards, cosmetic) -> skip
            parts = line.split()
            if parts[0] in ('0.0.0.0','127.0.0.1','::1','::'):
                entries = parts[1:]
            else:
                entries = parts if len(parts) == 1 else []
            for d in entries:
                d = norm(d)
                if valid_domain(d):
                    domains.add(d)
                else:
                    skipped += 1
    if allow:
        # @@||example.com^ allows the domain AND its subdomains. Removing only
        # the exact domain left 100+ explicitly-allowed subdomains blocked
        # (e.g. @@||lianmeng.360.cn^ vs block entry cm.lianmeng.360.cn).
        before = len(domains)

        def is_allowed(d):
            p = d
            while True:
                if p in allow:
                    return True
                i = p.find('.')
                if i < 0:
                    return False
                p = p[i + 1:]

        domains = {d for d in domains if not is_allowed(d)}
        print(f'allowlisted      : {before - len(domains):,} removed ({len(allow):,} @@ rules, incl. subdomains)', file=sys.stderr)
    if skipped:
        print(f'skipped rules    : {skipped:,} (adblock syntax that a DNS hash list cannot express)', file=sys.stderr)

    hashes = sorted(fnv(d.encode()) for d in domains)
    collisions = len(hashes) - len(set(hashes))
    uniq = sorted(set(hashes))                       # one entry per distinct hash
    with open(out, 'wb') as f:
        for h in uniq:
            f.write(h.to_bytes(HASH_BYTES, 'little'))

    n, size = len(uniq), len(uniq) * HASH_BYTES
    print(f'source domains   : {len(domains):,}')
    print(f'hash entries     : {n:,}  ({HASH_BYTES}-byte / {HASH_BYTES*8}-bit)')
    print(f'collisions       : {collisions}  (domains sharing a hash -> over-block)')
    print(f'flash blob       : {size:,} bytes  ({size/1024/1024:.2f} MB)  -> {out}')
    print(f'lookup           : ~{math.ceil(math.log2(max(n,2)))} reads/query')

if __name__ == '__main__':
    main()
