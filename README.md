# VPN Rules

A rule-list aggregator for Podkop and sing-box. Sources, custom lists, and generated artifacts are organized by routing profile. The shared builder can build additional profiles without profile-specific code. Only the `inside` profile is currently included.

## Stable URLs for Podkop

After the first successful GitHub Actions run, the files will be available at these stable URLs:

- VPN domains: `https://raw.githubusercontent.com/<OWNER>/<REPO>/main/inside/dist/vpn-domains.srs`
- VPN subnets: `https://raw.githubusercontent.com/<OWNER>/<REPO>/main/inside/dist/vpn-subnets.srs`
- DIRECT domains: `https://raw.githubusercontent.com/<OWNER>/<REPO>/main/inside/dist/direct-domains.srs`
- DIRECT subnets: `https://raw.githubusercontent.com/<OWNER>/<REPO>/main/inside/dist/direct-subnets.srs`

The same directory will contain `.lst` versions of these four sets for quick review in GitHub's web interface. These are review-only files: domain `.lst` files group entries by selector type and are not intended for Podkop. Use only `.srs` files on the router.

Replace `<OWNER>/<REPO>` with this GitHub repository's owner and name. The URLs remain stable as long as the repository is public. In Podkop, add the VPN files to **Remote Domain Lists** and **Remote Subnet Lists** in a section of type **VPN**. Add the DIRECT files to a separate section of type **Exclusion**. Remove overlapping built-in lists from the router if you want to use this aggregation as the source of truth.

### DIRECT precedence

Podkop's **Exclusion** connection type excludes matching domains and subnets from routing through any section. Add the DIRECT lists to a dedicated Exclusion section to ensure direct routing takes precedence over VPN rules, including overlapping suffixes and subnets. Add the VPN lists only to the VPN tunnel section. Unmatched traffic remains direct. This does not depend on the order of VPN sections.

Podkop supports `.srs` files in remote domain and subnet lists, so the URLs can be used directly without nested lists.

## Managing lists

- VPN domains: edit [`inside/vpn/additional.lst`](inside/vpn/additional.lst). Put one domain on each line; it matches the domain and its subdomains. The initial entry is `glassdoor.com`.
- DIRECT domains: edit [`inside/direct/additional.lst`](inside/direct/additional.lst) the same way. The file is empty initially.
- Sources: add entries to a direction's JSON manifest. Each source uses `name`, `format` (`txt`, `lst`, `json`, or `srs`), exactly one of `url` or `path`, and `kind` (`ruleset`, `domains`, or `subnets`; text sources may also use `auto`). Local `path` values are relative to that direction's directory. The editable `additional.lst` files are included as local sources in the same manifests as external lists.

Custom lists are plain text and can be edited through GitHub's web interface. A commit that changes source files or the builder triggers the workflow immediately; it does not wait for the schedule.

### Configured sources

`inside/vpn/sources.json` uses ITDog Russia Inside from `Russia/inside-raw.lst` and Telegram from the source files `Services/telegram.lst`, `Subnets/IPv4/telegram.lst`, and `Subnets/IPv6/telegram.lst`. Upstream compiles `inside-raw.lst` into an SRS containing `domain_suffix` rules, so the build uses the same domain rules from the text source. Russia Inside does not include Telegram. Upstream also publishes a Telegram SRS, but its generator combines domains and IPs in one rule; this profile uses the separate source files so domains and IP/CIDR entries can be placed in the corresponding outputs.

`inside/direct/sources.json` uses the full `ru-full.singbox.json` from RU Direct and `geosite-category-ip-geo-detect.srs` from SagerNet. It uses the full RU Direct tier and preserves the source selectors supported by the builder.

### Supported rule semantics

TXT/LST sources may contain domains or IP/CIDR entries. JSON/SRS inputs preserve exact domains, suffixes (including a leading dot), keywords, regexes, and `ip_cidr`. In sing-box Headless Rules, these selectors are alternatives (OR), so a rule containing domain selectors and `ip_cidr` can be split safely between the domain and subnet SRS files. Other Headless Rule conditions are combined with those selectors; the builder rejects rules with ports, network conditions, `invert`, logical rules, or unknown conditions because splitting them into these two outputs would change their meaning. IP addresses are normalized to CIDR, domains are lowercased, and duplicates are removed deterministically.

The builder combines values for each domain selector into one compact Headless Rule per domain SRS instead of emitting a separate rule for every domain. Extend the parser for a new rule type only with tests that verify its semantics. The build does not replace `dist` if any source download, parsing, compilation, or validation fails; it restores the previous directory if swapping the generated directory fails. The sing-box compiler is pinned to `1.14.4`, matching the engine version documented for Podkop 0.7.24. Generated binary sets are also checked by decompiling them.

## Build locally

Requirements: Python 3 and sing-box `1.14.4` in `PATH`.

```sh
python3 -m unittest discover -s tests -v
python3 scripts/build.py --profile inside
```

Create additional profiles as `<profile>/{vpn,direct,dist}`, with `sources.json` manifests and `additional.lst` files. GitHub Actions discovers each profile containing `vpn/sources.json` and builds it with the same code.

## Automation

The `.github/workflows/update.yaml` workflow runs when source files change, every six hours, and on manual dispatch. It prevents concurrent update runs, runs the tests, downloads sources with bounded retries, compiles and validates SRS files, and commits only changed SRS and review `.lst` artifacts. Changes limited to `dist` do not start another workflow run.

## Licenses and data attribution

The code in this repository is licensed under MIT (see [LICENSE](LICENSE)). The lists remain data from their respective authors and may have separate terms. Check the licenses and notices in the upstream sources before redistributing derived data: [ITDog allow-domains](https://github.com/itdoginfo/allow-domains), [RU Direct](https://github.com/kyoresuas/ru-direct) (the repository specifies MIT), and [SagerNet sing-geosite](https://github.com/SagerNet/sing-geosite). The build does not preserve upstream metadata that is not represented in the source rule-set format.
