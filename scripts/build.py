#!/usr/bin/env python3
"""Build profile rule sets from declarative JSON source manifests."""
import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_KEYS = ("domain", "domain_suffix", "domain_keyword", "domain_regex")
IP_KEYS = ("ip_cidr",)
SUPPORTED = set(DOMAIN_KEYS + IP_KEYS)


def fail(msg):
    raise ValueError(msg)


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail(f"invalid JSON in {path}: {exc}")


def fetch(url, attempts=3, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": "vpn-rules-builder/1.0"})
    error = None
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(64 * 1024 * 1024 + 1)
            if len(data) > 64 * 1024 * 1024:
                fail(f"source exceeds 64 MiB: {url}")
            if not data:
                fail(f"empty source: {url}")
            return data
        except Exception as exc:
            error = exc
            if attempt + 1 < attempts:
                time.sleep(2 ** attempt)
    fail(f"download failed after {attempts} attempts: {url}: {error}")


def decompile(path, sing_box):
    output = path.with_suffix(".json")
    result = subprocess.run([sing_box, "rule-set", "decompile", "--output", str(output), str(path)],
                            capture_output=True, text=True)
    if result.returncode:
        fail(f"cannot decompile SRS {path}: {result.stderr.strip()}")
    return load_json(output)


def source_data(spec, temp, sing_box, source_dir):
    fmt = spec["format"]
    if fmt not in ("txt", "lst", "json", "srs"):
        fail(f"unsupported source format {fmt!r} in {spec['name']}")
    has_url = "url" in spec
    has_path = "path" in spec
    if has_url == has_path:
        fail(f"source {spec['name']} must define exactly one of url or path")
    if has_url:
        data = fetch(spec["url"])
    else:
        local_path = (source_dir / spec["path"]).resolve()
        try:
            local_path.relative_to(source_dir.resolve())
        except ValueError:
            fail(f"local source path escapes its direction directory: {spec['path']}")
        try:
            data = local_path.read_bytes()
        except OSError as exc:
            fail(f"cannot read local source {local_path}: {exc}")
    path = temp / (spec["name"] + "." + fmt)
    path.write_bytes(data)
    kind = spec.get("kind", "auto")
    if fmt == "srs":
        if kind != "ruleset":
            fail(f"SRS source {spec['name']} must use kind=ruleset")
        return decompile(path, sing_box)
    if fmt == "json":
        if kind != "ruleset":
            fail(f"JSON source {spec['name']} must use kind=ruleset")
        return load_json(path)
    lines = data.decode("utf-8-sig").splitlines()
    domains, cidrs = [], []
    for number, line in enumerate(lines, 1):
        value = line.split("#", 1)[0].split("//", 1)[0].strip()
        if not value:
            continue
        try:
            cidrs.append(str(ipaddress.ip_network(value, strict=False)))
            continue
        except ValueError:
            pass
        if kind == "subnets":
            fail(f"invalid IP/CIDR at {spec['name']}:{number}: {value}")
        if kind == "domains" or kind == "auto":
            domains.append(normalize_domain(value, f"{spec['name']}:{number}", allow_leading_dot=True))
        else:
            fail(f"plain text source kind must be domains or subnets: {spec['name']}")
    if kind == "domains" and cidrs:
        fail(f"IP/CIDR in domain-only source {spec['name']}")
    if kind == "subnets" and domains:
        fail(f"domain in subnet-only source {spec['name']}")
    rules = []
    if domains:
        rules.append({"domain_suffix": sorted(set(domains))})
    if cidrs:
        rules.append({"ip_cidr": sorted(set(cidrs), key=ip_sort_key)})
    return {"version": 3, "rules": rules}


def normalize_domain(value, where="domain", allow_leading_dot=False):
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    leading_dot = allow_leading_dot and value.startswith(".")
    if leading_dot:
        value = value[1:]
    if not value or len(value) > 253 or any(not p or len(p) > 63 for p in value.split(".")):
        fail(f"invalid domain at {where}: {value!r}")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*", value):
        fail(f"invalid domain at {where}: {value!r}")
    return ("." if leading_dot else "") + value


def ip_sort_key(value):
    network = ipaddress.ip_network(value)
    return (network.version, int(network.network_address), network.prefixlen)


def render_domain_list(rules):
    """Render a readable review artifact without discarding selector types."""
    lines = ["# Review only; this file is not a Podkop-importable domain list."]
    for key in DOMAIN_KEYS:
        values = set()
        for rule in rules:
            if key not in rule:
                continue
            selector_values = rule[key]
            if isinstance(selector_values, str):
                values.add(selector_values)
            else:
                values.update(selector_values)
        values = sorted(values)
        if not values:
            continue
        lines.extend(["", f"# selector: {key}"])
        lines.extend(values)
    return "\n".join(lines) + "\n"


def render_subnet_list(subnets):
    return "# Review only; one normalized IP/CIDR per line.\n" + "\n".join(subnets) + "\n"


def parse_ruleset(document, source_name):
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        fail(f"{source_name}: expected sing-box rule-set JSON with rules array")
    version = document.get("version")
    if not isinstance(version, int) or version < 1 or version > 5:
        fail(f"{source_name}: unsupported or missing sing-box rule-set version: {version!r}")
    domains, subnets = [], []
    for idx, rule in enumerate(document["rules"]):
        if not isinstance(rule, dict):
            fail(f"{source_name}: rule {idx} is not an object")
        keys = set(rule)
        unsupported = keys - SUPPORTED
        if unsupported:
            fail(f"{source_name}: cannot preserve rule {idx} selectors: {', '.join(sorted(unsupported))}")
        dkeys, ikeys = keys & set(DOMAIN_KEYS), keys & set(IP_KEYS)
        if not dkeys and not ikeys:
            fail(f"{source_name}: rule {idx} has no supported domain/IP selector")
        # Sing-box Headless Rule treats domain selectors and ip_cidr as alternatives
        # (OR). Splitting these fields into separate domain and subnet lists preserves
        # that meaning as long as no other matching conditions are present.
        for key in dkeys:
            vals = rule[key]
            if not isinstance(vals, list) or not vals:
                fail(f"{source_name}: rule {idx} has invalid {key}")
            for value in vals:
                if key == "domain":
                    domains.append({key: normalize_domain(value, source_name)})
                elif key == "domain_suffix":
                    domains.append({key: normalize_domain(value, source_name, allow_leading_dot=True)})
                else:
                    if not isinstance(value, str) or not value:
                        fail(f"{source_name}: invalid {key} value in rule {idx}")
                    domains.append({key: value.lower() if key != "domain_regex" else value})
        for key in ikeys:
            vals = rule[key]
            if not isinstance(vals, list) or not vals:
                fail(f"{source_name}: rule {idx} has invalid {key}")
            for value in vals:
                try:
                    subnets.append(str(ipaddress.ip_network(value, strict=False)))
                except ValueError:
                    fail(f"{source_name}: invalid CIDR {value!r} in rule {idx}")
    return domains, subnets


def aggregate_domain_selectors(selectors):
    values_by_key = {key: set() for key in DOMAIN_KEYS}
    for selector in selectors:
        for key, values in selector.items():
            values_by_key[key].update(values if isinstance(values, list) else [values])
    aggregated = {
        key: sorted(values)
        for key, values in values_by_key.items()
        if values
    }
    return [aggregated] if aggregated else []


def compile_set(json_path, output, sing_box):
    result = subprocess.run([sing_box, "rule-set", "compile", "--output", str(output), str(json_path)],
                            capture_output=True, text=True)
    if result.returncode or not output.is_file() or output.stat().st_size < 8:
        fail(f"sing-box compilation failed for {json_path}: {result.stderr.strip()}")
    # Validation by decoding the just-built artifact catches corrupt/truncated output.
    validation = output.with_suffix(".validation.json")
    result = subprocess.run([sing_box, "rule-set", "decompile", "--output", str(validation), str(output)],
                            capture_output=True, text=True)
    if result.returncode:
        fail(f"sing-box produced invalid SRS {output}: {result.stderr.strip()}")
    load_json(validation)


def build(profile, sing_box):
    profile_dir = ROOT / profile
    if not profile_dir.is_dir():
        fail(f"profile directory does not exist: {profile}")
    stage = Path(tempfile.mkdtemp(prefix="vpn-rules-"))
    try:
        all_values = {"vpn": [[], []], "direct": [[], []]}
        for direction in ("vpn", "direct"):
            manifest_path = profile_dir / direction / "sources.json"
            manifest = load_json(manifest_path)
            if not isinstance(manifest.get("sources"), list):
                fail(f"{manifest_path}: expected sources array")
            for spec in manifest["sources"]:
                if not all(k in spec for k in ("name", "format")) or ("url" in spec) == ("path" in spec):
                    fail(f"incomplete source entry in {manifest_path}: {spec}")
                d, ip = parse_ruleset(source_data(spec, stage, sing_box, manifest_path.parent), spec["name"])
                all_values[direction][0].extend(d)
                all_values[direction][1].extend(ip)
        # Exclusion is what guarantees DIRECT precedence for any overlap in Podkop.
        # Remove exact duplicates here to keep the VPN artifact smaller; broader overlaps
        # remain represented accurately in both source lists.
        direct_domain_keys = {json.dumps(x, sort_keys=True) for x in all_values["direct"][0]}
        vpn_domains = [x for x in all_values["vpn"][0] if json.dumps(x, sort_keys=True) not in direct_domain_keys]
        direct_cidrs = set(all_values["direct"][1])
        vpn_cidrs = [x for x in all_values["vpn"][1] if x not in direct_cidrs]
        outputs = {}
        for direction, domains, subnets in (("vpn", vpn_domains, vpn_cidrs), ("direct", all_values["direct"][0], all_values["direct"][1])):
            domains = sorted(set((json.dumps(x, sort_keys=True) for x in domains)))
            domains = [json.loads(x) for x in domains]
            domains = aggregate_domain_selectors(domains)
            subnets = sorted(set(subnets), key=ip_sort_key)
            for label, rules in (("domains", domains), ("subnets", [{"ip_cidr": subnets}] if subnets else [])):
                doc = {"version": 3, "rules": rules}
                source_path = stage / f"{direction}-{label}.json"
                source_path.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
                output = stage / f"{direction}-{label}.srs"
                compile_set(source_path, output, sing_box)
                outputs[output.name] = output
                review_output = stage / f"{direction}-{label}.lst"
                if label == "domains":
                    review_output.write_text(render_domain_list(domains), encoding="utf-8")
                else:
                    review_output.write_text(render_subnet_list(subnets), encoding="utf-8")
                outputs[review_output.name] = review_output
        dist = profile_dir / "dist"
        dist.mkdir(exist_ok=True)
        # Publish as one directory swap so failures never expose partial outputs.
        staged_dist = stage / "dist"
        staged_dist.mkdir()
        for name, source in outputs.items():
            shutil.copyfile(source, staged_dist / name)
        old = dist.with_name("dist.old")
        if old.exists():
            shutil.rmtree(old)
        if dist.exists():
            dist.rename(old)
        try:
            staged_dist.rename(dist)
        except Exception:
            if old.exists() and not dist.exists():
                old.rename(dist)
            raise
        if old.exists():
            shutil.rmtree(old)
        print(f"Built {len(outputs)} rule sets for profile {profile}")
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="inside")
    parser.add_argument("--sing-box", default="sing-box")
    args = parser.parse_args()
    try:
        build(args.profile, args.sing_box)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
