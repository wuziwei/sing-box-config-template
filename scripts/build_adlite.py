#!/usr/bin/env python3
"""
build_adlite.py - Build merged, false-positive-filtered AdGuard ruleset (adlite.json & adlite.srs)
for sing-box from HaGeZi Light and AWAvenue-Ads-Rule.
"""

import json
import os
import re
import subprocess
import urllib.request
from typing import List, Set, Tuple

HAGEZI_LIGHT_URL = (
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"
)
AWAVENUE_ADS_URL = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"
)

# Public upstream false-positive domains in adblock lists that break core media/IM CDN functionality
FALSE_POSITIVE_ALLOW_SUFFIX: Set[str] = {
    "vodplayer.wxamedia.com",
}

FALSE_POSITIVE_ALLOW_EXACT: Set[str] = {
    "szlong.weixin.qq.com",
    "wxsnsdy.tc.qq.com",
    "wxsnsdy.wxs.qq.com",
    "wxsnsdythumb.wxs.qq.com",
    "wxsmw.wxs.qq.com",
    "wxa.wxs.qq.com",
    "wximg.wxs.qq.com",
    "gvideo.qpic.cn",
    "video.dispatch.tc.qq.com",
    "vlive.qqvideo.tc.qq.com",
    "vpic.video.qq.com",
    "sec.video.qq.com",
    "sdkconfig.video.qq.com",
    "sdksp.video.qq.com",
    "appcfg.v.qq.com",
    "commdata.v.qq.com",
    "mcgi.v.qq.com",
    "tmfsdk.m.qq.com",
    "tmfmazu.m.qq.com",
    "punch.p2p.qq.com",
    "apd-pcdnwxlogin.teg.tencent-cloud.net",
    "apd-pcdnwxnat.teg.tencent-cloud.net",
    "apd-pcdnwxstat.teg.tencent-cloud.net",
    "apd-pcdnvodstat.teg.tencent-cloud.net",
    "wxaintpcos.wxqcloud.qq.com.cn",
    "img2.360buyimg.com",
    "mapi.m.jd.com",
    "chat1.jd.com",
}


def find_sing_box() -> str:
    """Locate sing-box binary in PATH or standard Homebrew location."""
    for p in os.environ.get("PATH", "").split(os.pathsep):
        cand = os.path.join(p, "sing-box")
        if os.access(cand, os.X_OK):
            return cand
    if os.access("/opt/homebrew/bin/sing-box", os.X_OK):
        return "/opt/homebrew/bin/sing-box"
    raise FileNotFoundError("sing-box binary not found")


def fetch_text(url: str) -> str:
    """Download remote filter text with timeout."""
    req = urllib.request.Request(url, headers={"User-Agent": "SingBoxRulesetBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def parse_adguard_lines(
    text: str,
) -> Tuple[Set[str], Set[str], Set[str], Set[str], Set[str], Set[str]]:
    """
    Parse AdGuard / ABP filter syntax into sing-box domain rule buckets
    along with @@ allowlist entries.
    """
    exact_domains: Set[str] = set()
    suffixes: Set[str] = set()
    keywords: Set[str] = set()
    regexes: Set[str] = set()
    allow_suffix: Set[str] = set()
    allow_exact: Set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        if "$" in line:
            rule_part, mod = line.split("$", 1)
            if mod.strip().lower() != "important":
                continue
            line = rule_part.strip()
        if not line or "/" in line:
            continue

        if line.startswith("@@||") and line.endswith("^"):
            dom = line[4:-1].strip().lower()
            if dom and "*" not in dom:
                allow_suffix.add(dom)
        elif line.startswith("@@|") and line.endswith("^"):
            dom = line[3:-1].strip().lower()
            if dom and "*" not in dom:
                allow_exact.add(dom)
        elif line.startswith("||") and line.endswith("^"):
            dom = line[2:-1].strip().lower()
            if dom and "*" not in dom and "." in dom:
                suffixes.add(dom)
        elif line.startswith("|") and line.endswith("^"):
            dom = line[1:-1].strip().lower()
            if dom and "*" not in dom and "." in dom:
                exact_domains.add(dom)
        elif "*" in line:
            trimmed = line.strip("*").lower()
            if not trimmed or "." not in trimmed:
                continue
            if line.startswith("*") and line.endswith("*") and "*" not in trimmed:
                keywords.add(trimmed)
            else:
                regex = "^" + ".*".join(re.escape(p) for p in line.lower().split("*")) + "$"
                re.compile(regex)
                regexes.add(regex)

    return exact_domains, suffixes, keywords, regexes, allow_suffix, allow_exact


def is_allowed(dom: str, allow_suffix: Set[str], allow_exact: Set[str]) -> bool:
    """Return True if domain matches exact or suffix allowlist."""
    d = dom.lower()
    if d in allow_exact:
        return True
    parts = d.split(".")
    for i in range(len(parts)):
        if ".".join(parts[i:]) in allow_suffix:
            return True
    return False


def main() -> None:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rules_dir = os.path.join(base_dir, "rules")
    os.makedirs(rules_dir, exist_ok=True)

    out_json = os.path.join(rules_dir, "adlite.json")
    out_srs = os.path.join(rules_dir, "adlite.srs")

    print(f"Downloading HaGeZi Light from: {HAGEZI_LIGHT_URL}")
    hg_text = fetch_text(HAGEZI_LIGHT_URL)
    print(f"Downloading AWAvenue Ads from: {AWAVENUE_ADS_URL}")
    aw_text = fetch_text(AWAVENUE_ADS_URL)

    exact_domains: Set[str] = set()
    suffixes: Set[str] = set()
    keywords: Set[str] = set()
    regexes: Set[str] = set()
    allow_suffix: Set[str] = set(FALSE_POSITIVE_ALLOW_SUFFIX)
    allow_exact: Set[str] = set(FALSE_POSITIVE_ALLOW_EXACT)

    for label, txt in (("HaGeZi Light", hg_text), ("AWAvenue Ads", aw_text)):
        ed, suf, kw, rgx, asuf, aex = parse_adguard_lines(txt)
        print(f"  {label}: exact={len(ed)}, suffix={len(suf)}, keyword={len(kw)}, regex={len(rgx)}")
        exact_domains.update(ed)
        suffixes.update(suf)
        keywords.update(kw)
        regexes.update(rgx)
        allow_suffix.update(asuf)
        allow_exact.update(aex)

    exact_domains = {d for d in exact_domains if not is_allowed(d, allow_suffix, allow_exact)}
    suffixes = {s for s in suffixes if not is_allowed(s, allow_suffix, allow_exact)}

    # Drop redundant exact domains already covered by domain_suffix
    filtered_exact: List[str] = []
    for d in sorted(exact_domains):
        parts = d.split(".")
        covered = any(".".join(parts[i:]) in suffixes for i in range(len(parts)))
        if not covered:
            filtered_exact.append(d)

    rule_obj = {}
    if filtered_exact:
        rule_obj["domain"] = filtered_exact
    if suffixes:
        rule_obj["domain_suffix"] = sorted(suffixes)
    if keywords:
        rule_obj["domain_keyword"] = sorted(keywords)
    if regexes:
        rule_obj["domain_regex"] = sorted(regexes)

    output_data = {
        "version": 3,
        "rules": [rule_obj],
    }

    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
        f.write("\n")

    total = len(filtered_exact) + len(suffixes) + len(keywords) + len(regexes)
    print(f"Saved merged adlite.json ({total} rules) -> {out_json}")

    sing_box_cmd = find_sing_box()
    print("Compiling adlite.json to adlite.srs...")
    subprocess.run([sing_box_cmd, "rule-set", "compile", out_json, "-o", out_srs], check=True)
    print(f"Successfully generated: {out_srs} ({os.path.getsize(out_srs):,} bytes)")


if __name__ == "__main__":
    main()
