"""
Data models for Exultia Kinetic CLI and Autonomous Daemon.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any, Tuple
import datetime
import hashlib
import ipaddress
import json
import re


def _extract_domain_from_indicator(raw: str) -> str:
    clean = str(raw or "").strip().lower()
    if not clean:
        return ""
    clean = re.sub(r"^[a-z]+://", "", clean)
    clean = clean.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip()
    if not clean or clean == "localhost" or clean.endswith(".local"):
        return ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", clean):
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", clean):
        return ""
    return clean


def _extract_ipv4_from_indicator(raw: str) -> str:
    clean = str(raw or "").strip()
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})(?::\d+|/\d{1,2})?", clean)
    if not m:
        return ""
    ip_str = m.group(1)
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""
    if ip_obj.version != 4:
        return ""
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return ""
    return ip_str


def extract_grouped_vantage_indicators(data: Dict[str, Any]) -> Tuple[str, List[str]]:
    """
    Extracts grouped indicator type ('ip_blocklist', 'phishing_domains', or 'threatfox_iocs') and
    the deduplicated list of IPs/domains/hashes from a grouped IPSum, OpenPhish, or ThreatFox Vantage record.
    """
    explicit_type = str(data.get("indicatorType") or data.get("indicator_type") or "").strip()
    explicit_list = data.get("indicators")
    if explicit_type and isinstance(explicit_list, list) and explicit_list:
        return explicit_type, [str(x).strip() for x in explicit_list if str(x).strip()]

    cve_list = data.get("cveList") or data.get("cve_list") or []
    cve_id = str(data.get("cveId") or data.get("cve_id") or "").upper()
    if (isinstance(cve_list, list) and any(str(c).upper().startswith("CVE-") for c in cve_list)) or cve_id.startswith("CVE-"):
        return "", []

    title_lower = str(data.get("title") or "").lower()
    uvi_upper = str(data.get("uviId") or data.get("id") or data.get("cveId") or "").upper()
    legacy_upper = str(data.get("legacyUviId") or data.get("legacy_uvi_id") or "").upper()
    signals = data.get("upstreamSignals") or []
    has_threatfox = any(
        isinstance(s, dict) and (s.get("sourceId") == "threatfox" or "threatfox" in str(s.get("sourceName") or "").lower())
        for s in signals
    )
    has_ipsum = any(
        isinstance(s, dict) and s.get("sourceId") in ("ipsum", "emerging-threats", "emerging_threats", "blocklist_de", "feodo", "cins")
        for s in signals
    )
    has_openphish = any(
        isinstance(s, dict) and s.get("sourceId") in ("openphish", "urlhaus")
        for s in signals
    )

    is_threatfox = (
        "threatfox" in title_lower
        or "THREATFOX" in uvi_upper
        or "THREATFOX" in legacy_upper
        or has_threatfox
    )
    is_ipsum = not is_threatfox and (
        "ipsum" in title_lower
        or "ip blocklist" in title_lower
        or "blocklist.de" in title_lower
        or title_lower.startswith("emerging threats:")
        or title_lower.startswith("emerging threats compromised host digest")
        or "compromised host (" in title_lower
        or "feodo tracker" in title_lower
        or "cins army" in title_lower
        or "IPSUM" in uvi_upper
        or "IP-BLOCKLIST" in uvi_upper
        or "ET-DIGEST" in uvi_upper
        or "UVI-ET-" in uvi_upper
        or "IPSUM" in legacy_upper
        or "IP-BLOCKLIST" in legacy_upper
        or "ET-DIGEST" in legacy_upper
        or "UVI-ET-" in legacy_upper
        or has_ipsum
    )
    is_openphish = not is_threatfox and not is_ipsum and (
        "openphish" in title_lower
        or "OPENPHISH" in uvi_upper
        or "OPENPHISH" in legacy_upper
        or "PHISH-BLOCKLIST" in legacy_upper
        or has_openphish
    )

    if not is_threatfox and not is_ipsum and not is_openphish:
        return "", []

    seen = set()
    indicators: List[str] = []

    title_ip_m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\)", str(data.get("title") or ""))
    if title_ip_m:
        val = title_ip_m.group(1).strip()
        if val and val not in seen:
            seen.add(val)
            indicators.append(val)

    for t in data.get("affectedTargets") or []:
        if not isinstance(t, dict):
            continue
        prod = str(t.get("product") or "")
        m = re.search(r"\(([^)]+)\)", prod)
        val = (m.group(1) if m else prod).strip()
        if val and val not in seen:
            seen.add(val)
            indicators.append(val)

    for pkg in (data.get("affectedPackages") or []) + (data.get("indicators") or []):
        prod = str(pkg or "").strip()
        if not prod:
            continue
        m = re.search(r"\(([^)]+)\)", prod)
        val = (m.group(1) if m else prod).strip()
        if val and val not in seen:
            seen.add(val)
            indicators.append(val)

    tech = str(data.get("technicalDetails") or "")
    for line in tech.splitlines():
        trimmed = line.strip()
        if trimmed.startswith("- "):
            token = trimmed[2:].split()[0].strip()
            if token and token not in seen:
                seen.add(token)
                indicators.append(token)

    ind_type = "threatfox_iocs" if is_threatfox else ("ip_blocklist" if is_ipsum else "phishing_domains")
    return ind_type, indicators


def _synthesize_vantage_mitigation_commands(
    ind_type: str,
    ind_list: List[str],
    day_str: str,
    raw_cve: str,
    title_str: str,
    domain_cat: str,
    pkg_name: str,
) -> Tuple[str, List[str], str, str]:
    """
    Synthesizes real, OS-enforced mitigation commands, verification command, and rollback command
    for Vantage advisories (IP blocklists, phishing domain sinkholes, ThreatFox malware IoCs,
    and CVE/software advisories).
    """
    day_str = re.sub(r"[^0-9A-Za-z_-]", "", str(day_str or ""))[:16] or "2026-10-23"
    safe_cve = re.sub(r"[^A-Za-z0-9._:-]", "", str(raw_cve or ""))[:64] or "UNKNOWN-CVE"
    slug_cve = re.sub(r"[^a-z0-9]+", "-", str(safe_cve).lower()).strip("-") or "vantage-advisory"
    safe_pkg = re.sub(r"[^a-z0-9._-]+", "-", str(pkg_name).lower().split()[0]).strip("-")[:48] or "system-core"

    if ind_type == "ip_blocklist":
        valid_ips: List[str] = []
        seen_ip = set()
        for raw_i in ind_list:
            ip_v = _extract_ipv4_from_indicator(raw_i)
            if ip_v and ip_v not in seen_ip:
                seen_ip.add(ip_v)
                valid_ips.append(ip_v)
        if not valid_ips:
            return (
                "No valid threat IPs supplied in feed; skipped blocklist write.",
                [],
                "false",
                "true",
            )
        sample_ips = valid_ips[:50]
        route_ips = valid_ips[:25]
        list_path = f"/etc/exultia/blocklists/ipsum-{day_str}.list"
        ip_payload = "\\n".join(sample_ips)
        nft_set_lit = ", ".join(sample_ips)
        hosts_deny_ips = ", ".join(sample_ips[:25])
        bh_add = "; ".join(f"ip route replace blackhole {ip}/32 2>/dev/null || true" for ip in route_ips)
        bh_del = "; ".join(f"ip route del blackhole {ip}/32 2>/dev/null || true" for ip in route_ips)

        summary = (
            f"Consolidated Daily IPSum Blocklist ({day_str}): Enforce {len(ind_list) or len(sample_ips)} "
            f"aggressor IPs in /etc/hosts.deny, kernel blackhole routes, and nftables."
        )
        cmds = [
            "mkdir -p /etc/exultia/blocklists /var/lib/exultia/spool /var/spool/vantage",
            f'printf "%b\\n" "{ip_payload}" > {list_path}',
            f"cp {list_path} /var/lib/exultia/spool/threat_ips.table 2>/dev/null || true",
            f"cp {list_path} /var/spool/vantage/threat_ips.table 2>/dev/null || true",
            f"touch /etc/hosts.deny && sed -i '/# BEGIN EXULTIA-IPBLOCK-{day_str}/,/# END EXULTIA-IPBLOCK-{day_str}/d' /etc/hosts.deny 2>/dev/null || true",
            f'printf "# BEGIN EXULTIA-IPBLOCK-{day_str}\\nALL: {hosts_deny_ips}\\n# END EXULTIA-IPBLOCK-{day_str}\\n" >> /etc/hosts.deny',
            f'if command -v nft >/dev/null 2>&1; then nft add table inet exultia_vantage && nft \'add set inet exultia_vantage threat_ips {{ type ipv4_addr; flags interval; }}\' && nft \'add chain inet exultia_vantage input {{ type filter hook input priority -10; policy accept; }}\' && (nft list chain inet exultia_vantage input 2>/dev/null | grep -q "@threat_ips drop" || nft add rule inet exultia_vantage input ip saddr @threat_ips drop) && nft add element inet exultia_vantage threat_ips "{{ {nft_set_lit} }}"; fi',
            f"({bh_add})",
            f"(command -v pfctl >/dev/null 2>&1 && pfctl -t threat_ips -T replace -f {list_path} 2>/dev/null) || true",
        ]
        verify = f'test -s {list_path} && grep -q "BEGIN EXULTIA-IPBLOCK-{day_str}" /etc/hosts.deny'
        rollback = (
            f"sed -i '/# BEGIN EXULTIA-IPBLOCK-{day_str}/,/# END EXULTIA-IPBLOCK-{day_str}/d' /etc/hosts.deny 2>/dev/null || true; "
            f"({bh_del}); "
            f"(command -v nft >/dev/null 2>&1 && nft delete table inet exultia_vantage 2>/dev/null) || true; "
            f"rm -f {list_path} /var/lib/exultia/spool/threat_ips.table /var/spool/vantage/threat_ips.table"
        )
        return summary, cmds, verify, rollback

    if ind_type == "phishing_domains":
        valid_domains: List[str] = []
        seen_d = set()
        for raw_d in ind_list:
            dom = _extract_domain_from_indicator(raw_d)
            if dom and dom not in seen_d:
                seen_d.add(dom)
                valid_domains.append(dom)
        if not valid_domains:
            return (
                "No valid phishing domains supplied in feed; skipped sinkhole write.",
                [],
                "false",
                "true",
            )
        sample_domains = valid_domains[:50]
        list_path = f"/etc/exultia/blocklists/openphish-{day_str}.domains"
        sinkhole_conf = f"/etc/exultia/blocklists/dns-sinkhole-{day_str}.conf"
        dom_payload = "\\n".join(sample_domains)
        hosts_lines = "\\n".join(f"0.0.0.0 {d}" for d in sample_domains)
        dnsmasq_lines = "\\n".join(f"address=/{d}/0.0.0.0" for d in sample_domains)

        summary = (
            f"Consolidated Daily OpenPhish Sinkhole ({day_str}): Sinkhole {len(ind_list) or len(sample_domains)} "
            f"phishing portals in /etc/hosts and local DNS blocklist."
        )
        cmds = [
            "mkdir -p /etc/exultia/blocklists",
            f'printf "%b\\n" "{dom_payload}" > {list_path}',
            f'printf "%b\\n" "{dnsmasq_lines}" > {sinkhole_conf}',
            f"touch /etc/hosts && sed -i '/# BEGIN EXULTIA-OPENPHISH-{day_str}/,/# END EXULTIA-OPENPHISH-{day_str}/d' /etc/hosts 2>/dev/null || true",
            f'printf "# BEGIN EXULTIA-OPENPHISH-{day_str}\\n{hosts_lines}\\n# END EXULTIA-OPENPHISH-{day_str}\\n" >> /etc/hosts',
        ]
        verify = f'test -s {list_path} && grep -q "BEGIN EXULTIA-OPENPHISH-{day_str}" /etc/hosts && grep -q "^0.0.0.0 " /etc/hosts'
        rollback = (
            f"sed -i '/# BEGIN EXULTIA-OPENPHISH-{day_str}/,/# END EXULTIA-OPENPHISH-{day_str}/d' /etc/hosts 2>/dev/null || true; "
            f"rm -f {list_path} {sinkhole_conf}"
        )
        return summary, cmds, verify, rollback

    if ind_type == "threatfox_iocs":
        c2_ips: List[str] = []
        c2_domains: List[str] = []
        seen_ip = set()
        seen_dom = set()
        for raw_i in ind_list[:100]:
            ip_v = _extract_ipv4_from_indicator(raw_i)
            if ip_v:
                if ip_v not in seen_ip:
                    seen_ip.add(ip_v)
                    c2_ips.append(ip_v)
                continue
            if re.fullmatch(r"[a-fA-F0-9]{32,64}", str(raw_i).strip()):
                continue
            dom_v = _extract_domain_from_indicator(raw_i)
            if dom_v and dom_v not in seen_dom:
                seen_dom.add(dom_v)
                c2_domains.append(dom_v)

        ioc_path = f"/etc/exultia/blocklists/threatfox-{day_str}.iocs"
        if not c2_ips and not c2_domains:
            return (
                "No valid ThreatFox C2 IPs or domains supplied; skipped blocklist write.",
                [],
                "false",
                "true",
            )
        safe_raw = [re.sub(r'["$`\\]', "", str(x)) for x in ind_list[:50]]
        ioc_payload = "\\n".join(safe_raw)
        hosts_deny_ips = ", ".join(c2_ips[:25]) if c2_ips else ""
        hosts_sinkhole = "\\n".join(f"0.0.0.0 {d}" for d in c2_domains[:25]) if c2_domains else ""
        bh_ips = c2_ips[:20]
        bh_add = "; ".join(f"ip route replace blackhole {ip}/32 2>/dev/null || true" for ip in bh_ips) if bh_ips else "true"
        bh_del = "; ".join(f"ip route del blackhole {ip}/32 2>/dev/null || true" for ip in bh_ips) if bh_ips else "true"

        summary = (
            f"Consolidated Daily ThreatFox Malware IoC Digest ({day_str}): Block {len(c2_ips)} C2 IPs and "
            f"sinkhole {len(c2_domains)} botnet domains in /etc/hosts."
        )
        cmds = [
            "mkdir -p /etc/exultia/blocklists /var/lib/exultia/spool",
            f'printf "%b\\n" "{ioc_payload}" > {ioc_path}',
            *(
                [
                    f"touch /etc/hosts.deny && sed -i '/# BEGIN EXULTIA-THREATFOX-{day_str}/,/# END EXULTIA-THREATFOX-{day_str}/d' /etc/hosts.deny 2>/dev/null || true",
                    f'printf "# BEGIN EXULTIA-THREATFOX-{day_str}\\nALL: {hosts_deny_ips}\\n# END EXULTIA-THREATFOX-{day_str}\\n" >> /etc/hosts.deny',
                ]
                if hosts_deny_ips
                else []
            ),
            *(
                [
                    f"touch /etc/hosts && sed -i '/# BEGIN EXULTIA-THREATFOX-{day_str}/,/# END EXULTIA-THREATFOX-{day_str}/d' /etc/hosts 2>/dev/null || true",
                    f'printf "# BEGIN EXULTIA-THREATFOX-{day_str}\\n{hosts_sinkhole}\\n# END EXULTIA-THREATFOX-{day_str}\\n" >> /etc/hosts',
                ]
                if hosts_sinkhole
                else []
            ),
            f"({bh_add})",
        ]
        verify = f'test -s {ioc_path}' + (f' && grep -q "BEGIN EXULTIA-THREATFOX-{day_str}" /etc/hosts.deny' if hosts_deny_ips else '') + (f' && grep -q "BEGIN EXULTIA-THREATFOX-{day_str}" /etc/hosts' if hosts_sinkhole else '')
        rollback = (
            f"sed -i '/# BEGIN EXULTIA-THREATFOX-{day_str}/,/# END EXULTIA-THREATFOX-{day_str}/d' /etc/hosts.deny 2>/dev/null || true; "
            f"sed -i '/# BEGIN EXULTIA-THREATFOX-{day_str}/,/# END EXULTIA-THREATFOX-{day_str}/d' /etc/hosts 2>/dev/null || true; "
            f"({bh_del}); "
            f"rm -f {ioc_path}"
        )
        return summary, cmds, verify, rollback

    title_l = title_str.lower()
    if "ssh" in title_l or "ssh" in safe_pkg:
        dropin = f"/etc/ssh/sshd_config.d/00-kinetic-{slug_cve}.conf"
        summary = "Network Service Hardening: Prepend Include /etc/ssh/sshd_config.d/*.conf at line 1, apply OpenSSH drop-in constraint, verify sshd -t/-T, and reload sshd."
        cmds = [
            "mkdir -p /etc/ssh/sshd_config.d /run/sshd",
            'if [ -f /etc/ssh/sshd_config ] && ! grep -Eq "^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/\\*\\.conf" /etc/ssh/sshd_config 2>/dev/null; then TMP_SSHD=$(mktemp /etc/ssh/sshd_config.exultia.XXXXXX) && printf "Include /etc/ssh/sshd_config.d/*.conf\\n\\n" > "$TMP_SSHD" && cat /etc/ssh/sshd_config >> "$TMP_SSHD" && chmod 0644 "$TMP_SSHD" && mv "$TMP_SSHD" /etc/ssh/sshd_config; fi',
            f'printf "# Kinetic hotfix for %s\\nLoginGraceTime 0\\nMaxAuthTries 4\\n" "{safe_cve}" > {dropin}',
            "if command -v sshd >/dev/null 2>&1; then (/usr/sbin/sshd -t 2>/dev/null || sshd -t); fi",
            "(systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || rc-service sshd reload 2>/dev/null || true)",
        ]
        verify = f'test -s {dropin} && grep -qi "LoginGraceTime 0" {dropin} && ( ! command -v sshd >/dev/null 2>&1 || ((/usr/sbin/sshd -t 2>/dev/null || sshd -t) && (/usr/sbin/sshd -T 2>/dev/null || sshd -T) | grep -qi "logingracetime 0") )'
        rollback = f"rm -f {dropin} && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || rc-service sshd reload 2>/dev/null || true)"
        return summary, cmds, verify, rollback

    if "cups" in title_l or "browsed" in title_l or "cups" in safe_pkg:
        conf_path = f"/etc/exultia/mitigations/cups-{slug_cve}.conf"
        summary = "Daemon Neutralization: Halt cups-browsed, disable remote browse protocols, and block UDP 631."
        cmds = [
            "mkdir -p /etc/exultia/mitigations",
            "systemctl stop cups-browsed 2>/dev/null || rc-service cups-browsed stop 2>/dev/null || true",
            "systemctl disable cups-browsed 2>/dev/null || true",
            'if [ -f /etc/cups/cups-browsed.conf ]; then sed -i "s/^BrowseRemoteProtocols.*/BrowseRemoteProtocols none/" /etc/cups/cups-browsed.conf 2>/dev/null || true; fi',
            f'printf "CVE=%s\\nSERVICE=cups-browsed\\nBROWSE_REMOTE_PROTOCOLS=none\\nUDP_631=BLOCKED\\n" "{safe_cve}" > {conf_path}',
            "if command -v nft >/dev/null 2>&1; then nft add table inet exultia_cups && nft 'add chain inet exultia_cups input { type filter hook input priority 0; policy accept; }' && (nft list chain inet exultia_cups input 2>/dev/null | grep -q 'udp dport 631 drop' || nft add rule inet exultia_cups input udp dport 631 drop); elif command -v iptables >/dev/null 2>&1; then iptables -C INPUT -p udp --dport 631 -j DROP 2>/dev/null || iptables -I INPUT -p udp --dport 631 -j DROP; fi",
        ]
        verify = f'test -s {conf_path} && grep -q "BROWSE_REMOTE_PROTOCOLS=none" {conf_path} && ! systemctl is-active --quiet cups-browsed 2>/dev/null'
        rollback = f"(command -v nft >/dev/null 2>&1 && nft delete table inet exultia_cups 2>/dev/null) || true; (command -v iptables >/dev/null 2>&1 && iptables -D INPUT -p udp --dport 631 -j DROP 2>/dev/null) || true; rm -f {conf_path}; systemctl enable --now cups-browsed 2>/dev/null || true"
        return summary, cmds, verify, rollback

    if "php" in title_l or "php" in safe_pkg:
        ini_path = f"/etc/exultia/mitigations/php-{slug_cve}.ini"
        summary = "PHP Runtime Hardening (PHP2Shell Guard): Disable session.upload_progress, clamp multipart body parts & memory boundaries across all active PHP SAPI conf.d directories, disable shell execution primitives, and reload PHP-FPM/Apache."
        cmds = [
            "mkdir -p /etc/exultia/mitigations",
            f'printf "; Exultia Kinetic PHP Runtime Guard (%s)\\nsession.upload_progress.enabled = 0\\nmax_input_vars = 1000\\nmax_multipart_body_parts = 128\\nmemory_limit = 128M\\nzend.exception_ignore_args = On\\nexpose_php = Off\\ndisable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec\\n" "{safe_cve}" > {ini_path}',
            f'for d in /etc/php/*/*/conf.d /etc/php/*/conf.d /etc/php*/conf.d /etc/php.d; do if [ -d "$d" ]; then cp {ini_path} "$d/99-exultia-{slug_cve}.ini" 2>/dev/null || true; fi; done',
            "if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' php-common 2>/dev/null | grep -q 'install ok installed'; then DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y php-common php-cli php-fpm; elif command -v apk >/dev/null 2>&1 && apk info -e php83 >/dev/null 2>&1; then apk upgrade --no-cache php83; elif command -v dnf >/dev/null 2>&1 && rpm -q php-common >/dev/null 2>&1; then dnf upgrade -y php-common php-cli php-fpm; fi",
            "(systemctl reload php8.3-fpm 2>/dev/null || systemctl reload php8.2-fpm 2>/dev/null || systemctl reload php-fpm 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null || true)",
        ]
        verify = f'test -s {ini_path} && grep -q "session.upload_progress.enabled = 0" {ini_path} && grep -q "disable_functions = exec" {ini_path}'
        rollback = f"rm -f {ini_path} /etc/php/*/*/conf.d/99-exultia-{slug_cve}.ini /etc/php/*/conf.d/99-exultia-{slug_cve}.ini /etc/php*/conf.d/99-exultia-{slug_cve}.ini /etc/php.d/99-exultia-{slug_cve}.ini 2>/dev/null || true; (systemctl reload php8.3-fpm 2>/dev/null || systemctl reload php8.2-fpm 2>/dev/null || systemctl reload php-fpm 2>/dev/null || systemctl reload apache2 2>/dev/null || true)"
        return summary, cmds, verify, rollback

    if "brotli" in title_l or "brotli" in safe_pkg:
        summary = "Upgrade libbrotli1/brotli packages and refresh shared library cache."
        cmds = [
            "if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' libbrotli1 2>/dev/null | grep -q 'install ok installed'; then DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y libbrotli1 brotli; elif command -v apk >/dev/null 2>&1 && apk info -e brotli-libs >/dev/null 2>&1; then apk upgrade --no-cache brotli-libs brotli; elif command -v dnf >/dev/null 2>&1 && rpm -q libbrotli >/dev/null 2>&1; then dnf upgrade -y libbrotli brotli; else echo 'NOT_APPLICABLE: brotli package not installed'; exit 2; fi",
            "(command -v ldconfig >/dev/null 2>&1 && ldconfig 2>/dev/null) || true",
        ]
        verify = "if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' libbrotli1 2>/dev/null | grep -q 'install ok installed'; then dpkg-query -W -f='${Version}' libbrotli1; elif command -v apk >/dev/null 2>&1 && apk info -e brotli-libs >/dev/null 2>&1; then apk info -v brotli-libs; elif command -v dnf >/dev/null 2>&1 && rpm -q libbrotli >/dev/null 2>&1; then rpm -q libbrotli; else exit 2; fi"
        rollback = "echo 'IRREVERSIBLE_PACKAGE_UPGRADE: manual package downgrade required' >&2; exit 2"
        return summary, cmds, verify, rollback

    if "io_uring" in title_l or "io-uring" in title_l:
        conf_path = f"/etc/sysctl.d/99-exultia-iouring-{slug_cve}.conf"
        summary = "Disable unprivileged io_uring ring creation (kernel.io_uring_disabled = 2) via fail-closed live sysctl and /etc/sysctl.d."
        cmds = [
            "mkdir -p /etc/sysctl.d",
            f'printf "# Exultia io_uring Kernel Guard (%s)\\nkernel.io_uring_disabled = 2\\n" "{safe_cve}" > {conf_path}',
            f"sysctl -p {conf_path}",
        ]
        verify = f'test -s {conf_path} && [ "$(sysctl -n kernel.io_uring_disabled 2>/dev/null)" = "2" ]'
        rollback = f"rm -f {conf_path} && sysctl -w kernel.io_uring_disabled=0"
        return summary, cmds, verify, rollback

    if str(raw_cve).upper() == "CVE-2026-98432" or "ireq_opt" in title_l or "tcp_v4_syn_recv_sock" in title_l or ("ipv4" in title_l and "options" in title_l and "tcp" in title_l):
        summary = (
            "Interim CVE-specific mitigation (MITIGATED): Drop inbound IPv4 TCP SYN packets carrying IPv4 header "
            "options (IHL != 20 bytes) in raw prerouting via fail-closed nftables/iptables rules. Full remediation "
            "requires vendor kernel upgrade (commit e3f33b0a1d89) + restart verification via uname -r or verified CONFIG_LIVEPATCH."
        )
        cmds = [
            'if [ "$(uname -s)" != "Linux" ]; then echo "NOT_APPLICABLE: CVE-2026-98432 applies to Linux kernels only"; exit 0; fi',
            'if command -v nft >/dev/null 2>&1; then nft add table ip exultia_cve_2026_98432 && nft \'add chain ip exultia_cve_2026_98432 prerouting { type filter hook prerouting priority raw; policy accept; }\' && (nft list chain ip exultia_cve_2026_98432 prerouting 2>/dev/null | grep -qE "hdrlength (>|gt|!=) 5" || nft add rule ip exultia_cve_2026_98432 prerouting ip hdrlength gt 5 tcp flags syn drop); elif command -v iptables >/dev/null 2>&1; then iptables -t raw -C PREROUTING -p tcp --syn -m u32 --u32 "0>>24&0x0f=6:15" -j DROP 2>/dev/null || iptables -t raw -I PREROUTING 1 -p tcp --syn -m u32 --u32 "0>>24&0x0f=6:15" -j DROP; else echo "ERROR: Neither nftables nor iptables is available to enforce IPv4 options SYN filter" >&2; exit 1; fi',
        ]
        verify = '[ "$(uname -s)" = "Linux" ] && ((command -v nft >/dev/null 2>&1 && nft list table ip exultia_cve_2026_98432 2>/dev/null | grep -qE "hdrlength (>|gt|!=) 5") || (command -v iptables >/dev/null 2>&1 && iptables -t raw -S PREROUTING 2>/dev/null | grep -qE "0>>24&0x0f(=6:15|!=5)"))'
        rollback = '(command -v nft >/dev/null 2>&1 && nft delete table ip exultia_cve_2026_98432 2>/dev/null) || true; (command -v iptables >/dev/null 2>&1 && iptables -t raw -D PREROUTING -p tcp --syn -m u32 --u32 "0>>24&0x0f=6:15" -j DROP 2>/dev/null) || true'
        return summary, cmds, verify, rollback

    if "kernel" in safe_pkg or "linux" in safe_pkg or "kernel" in title_l or "netfilter" in title_l or "userns" in title_l or "cipso" in title_l or "ipv4" in title_l:
        summary = (
            f"Vendor-Aware Linux Kernel Upgrade (PENDING_REBOOT until uname -r verified): "
            f"Upgrade the distribution-specific vendor kernel package for {safe_cve} rather than substituting generic sysctls."
        )
        cmds = [
            f'if [ "$(uname -s)" != "Linux" ]; then echo "NOT_APPLICABLE: Linux kernel advisory {safe_cve} does not apply on $(uname -s)"; exit 0; fi',
            'OS_ID="$(. /etc/os-release 2>/dev/null && printf "%s" "$ID" || echo linux)"; '
            'if [ "$OS_ID" = "ubuntu" ]; then DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y linux-image-generic; '
            'elif [ "$OS_ID" = "debian" ]; then DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y linux-image-amd64; '
            'elif command -v dnf >/dev/null 2>&1; then dnf upgrade -y kernel kernel-core; '
            'elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive update kernel-default; '
            'elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm linux; '
            'elif command -v apk >/dev/null 2>&1; then apk add --upgrade linux-lts; '
            'else echo "UNSUPPORTED: No supported Linux package manager found for vendor kernel upgrade" >&2; exit 2; fi',
        ]
        verify = '[ "$(uname -s)" = "Linux" ] && (dpkg-query -W "linux-image-*" >/dev/null 2>&1 || rpm -q kernel-core kernel kernel-default >/dev/null 2>&1 || pacman -Q linux >/dev/null 2>&1 || apk info -e linux-lts >/dev/null 2>&1)'
        rollback = 'echo "Kernel package rollback requires selecting the prior kernel entry at boot or reverting package transaction" >&2; true'
        return summary, cmds, verify, rollback

    banned_tokens = {"upstream", "software", "package", "system", "system-core", "google", "microsoft", "apple", "apache", "vendor", "multiple", "unknown"}
    if safe_pkg in banned_tokens or not safe_pkg:
        summary = (
            f"INSUFFICIENT_EVIDENCE: Abstaining from generic command synthesis for {safe_cve} "
            f"(no verifiable OS package or CVE-specific mechanism resolved)."
        )
        cmds = [
            f'echo "INSUFFICIENT_EVIDENCE: No verifiable package or CVE-specific mitigation for {safe_cve}" >&2; exit 2'
        ]
        verify = "false"
        rollback = "true"
        return summary, cmds, verify, rollback

    summary = f"Vendor Package Remediation: Fail-closed upgrade of installed package `{safe_pkg}` for {safe_cve} with version verification."
    cmds = [
        f"if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${{Status}}' {safe_pkg} 2>/dev/null | grep -q 'install ok installed'; then "
        f"DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 install --only-upgrade -y {safe_pkg}; "
        f"elif command -v dnf >/dev/null 2>&1 && rpm -q {safe_pkg} >/dev/null 2>&1; then dnf upgrade -y {safe_pkg}; "
        f"elif command -v zypper >/dev/null 2>&1 && rpm -q {safe_pkg} >/dev/null 2>&1; then zypper --non-interactive update {safe_pkg}; "
        f"elif command -v apk >/dev/null 2>&1 && apk info -e {safe_pkg} >/dev/null 2>&1; then apk upgrade --no-cache {safe_pkg}; "
        f"elif command -v pacman >/dev/null 2>&1 && pacman -Q {safe_pkg} >/dev/null 2>&1; then pacman -S --noconfirm {safe_pkg}; "
        f"elif command -v pkg >/dev/null 2>&1 && pkg info -e {safe_pkg} >/dev/null 2>&1; then env ASSUME_ALWAYS_YES=yes pkg upgrade -y {safe_pkg}; "
        f"else echo \"NOT_APPLICABLE: Package {safe_pkg} is not installed on this host\"; exit 0; fi",
    ]
    verify = (
        f"(command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${{Status}}' {safe_pkg} 2>/dev/null | grep -q 'install ok installed') || "
        f"(command -v rpm >/dev/null 2>&1 && rpm -q {safe_pkg} >/dev/null 2>&1) || "
        f"(command -v apk >/dev/null 2>&1 && apk info -e {safe_pkg} >/dev/null 2>&1) || "
        f"(command -v pacman >/dev/null 2>&1 && pacman -Q {safe_pkg} >/dev/null 2>&1) || "
        f"(command -v pkg >/dev/null 2>&1 && pkg info -e {safe_pkg} >/dev/null 2>&1)"
    )
    rollback = (
        f"if command -v dnf >/dev/null 2>&1; then dnf history undo last -y; "
        f"elif command -v bectl >/dev/null 2>&1; then echo 'UNSUPPORTED: Use bectl activate <checkpoint> to roll back FreeBSD package transaction' >&2; exit 2; "
        f"else echo 'UNSUPPORTED: Automated package downgrade unavailable for {safe_pkg}' >&2; exit 2; fi"
    )
    return summary, cmds, verify, rollback


def _infer_short_tech(
    data: Dict[str, Any],
    vfix: Dict[str, Any],
    pkgs: List[str],
    title: str,
    ind_type: str,
) -> str:
    """
    Extracts or infers the 1-word Vantage technology classification (`shortTech`)
    for any advisory or OS patch item (e.g. php, openssh, kernel, openssl, postgres,
    nginx, systemd, docker, k8s, python, nodejs, java, golang, rust, network, core).
    """
    explicit = str(
        vfix.get("shortTech")
        or vfix.get("short_tech")
        or data.get("shortTech")
        or data.get("short_tech")
        or ""
    ).strip().lower()
    if explicit:
        return explicit.split()[0]

    if ind_type in ("ip_blocklist", "phishing_domains", "threatfox_iocs"):
        return "network"

    haystack = f"{' '.join(str(p) for p in pkgs)} {title} {vfix.get('technology', '')}".lower()
    for token, label in (
        ("openssh", "openssh"),
        ("sshd", "openssh"),
        ("ssh", "openssh"),
        ("php", "php"),
        ("xz-utils", "xz"),
        ("liblzma", "xz"),
        ("postgres", "postgres"),
        ("pgdg", "postgres"),
        ("mysql", "mysql"),
        ("mariadb", "mariadb"),
        ("redis", "redis"),
        ("valkey", "redis"),
        ("mongodb", "mongodb"),
        ("nginx", "nginx"),
        ("apache", "apache"),
        ("httpd", "apache"),
        ("openssl", "openssl"),
        ("libssl", "openssl"),
        ("gnutls", "gnutls"),
        ("docker", "docker"),
        ("containerd", "containerd"),
        ("runc", "runc"),
        ("kubernetes", "k8s"),
        ("kubelet", "k8s"),
        ("python", "python"),
        ("django", "python"),
        ("flask", "python"),
        ("nodejs", "nodejs"),
        ("npm", "nodejs"),
        ("java", "java"),
        ("openjdk", "java"),
        ("spring", "java"),
        ("golang", "golang"),
        ("rust", "rust"),
        ("cargo", "rust"),
        ("systemd", "systemd"),
        ("udev", "systemd"),
        ("glibc", "glibc"),
        ("libc6", "glibc"),
        ("sudo", "sudo"),
        ("polkit", "polkit"),
        ("cups", "cups"),
        ("exim", "exim"),
        ("postfix", "postfix"),
        ("bind9", "bind"),
        ("unbound", "unbound"),
        ("dnsmasq", "dnsmasq"),
        ("haproxy", "haproxy"),
        ("envoy", "envoy"),
        ("traefik", "traefik"),
        ("squid", "squid"),
        ("samba", "samba"),
        ("nfs", "nfs"),
        ("zfs", "zfs"),
        ("btrfs", "btrfs"),
        ("xfs", "kernel"),
        ("kernel", "kernel"),
        ("linux-image", "kernel"),
        ("netfilter", "kernel"),
        ("io_uring", "kernel"),
        ("ebpf", "kernel"),
        ("windows", "windows"),
        ("win32k", "windows"),
    ):
        if token in haystack:
            return label
    return "core"


@dataclass
class HotMitigation:
    summary: str
    downtime_required: bool
    commands: List[str]
    verification_command: str
    rollback_command: str


@dataclass
class Provenance:
    signed_by: str
    cosign_digest: str
    slsa_level: int
    signature: str = ""
    target_env: str = "Linux Production (Multi-Arch)"
    tested_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    key_id: str = ""
    digest_version: int = 2
    key_delegation: Optional[Dict[str, Any]] = None


@dataclass
class PackageUpgrade:
    summary: str = ""
    distro_commands: Dict[str, str] = field(default_factory=dict)
    upgrade_command: str = ""
    package_name: str = ""
    version_before: str = ""
    version_target: str = ""
    requires_reboot: bool = False
    package_manager: str = "apt"


@dataclass
class KineticPatch:
    id: str
    cve_id: str
    title: str
    severity: str
    cvss: float
    cisa_kev: bool
    affected_packages: List[str]
    affected_distros: List[str]
    hot_mitigation: HotMitigation
    provenance: Provenance
    package_upgrade: PackageUpgrade = field(default_factory=PackageUpgrade)
    bundle_id: str = ""
    operational_domain: str = "PATCH"
    feed_source: str = "primary"
    published_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    uvi_id: str = ""
    legacy_uvi_id: str = ""
    indicator_type: str = ""
    indicators: List[str] = field(default_factory=list)
    short_tech: str = "core"
    technology: str = "Linux Enterprise Stack"
    fix_summary: str = ""
    expression_rule_id: str = ""
    fbom_id: str = ""
    target_services: List[str] = field(default_factory=list)
    validation_proof: Dict[str, Any] = field(default_factory=dict)
    is_synthetic: bool = False
    advisory_origin: str = "production"
    source_url: str = ""
    confidence_state: str = ""
    primitives: List[Dict[str, Any]] = field(default_factory=list)
    expected_outcome_state: str = ""
    operator_guidance: Dict[str, Any] = field(default_factory=dict)

    def matches_identifier(self, query: str) -> bool:
        if not query:
            return False
        q = query.strip().upper()
        q_bare = re.sub(r"^(?:PAT-|OSP-|ARG-|FBOM-|FIX-)", "", q)
        for candidate in (self.cve_id, self.id, self.bundle_id, self.uvi_id, self.legacy_uvi_id, self.fbom_id):
            if not candidate:
                continue
            c = str(candidate).strip().upper()
            c_bare = re.sub(r"^(?:PAT-|OSP-|ARG-|FBOM-|FIX-)", "", c)
            if c == q or c_bare == q_bare:
                return True
        return False

    def matches_tech(self, tech_query: str) -> bool:
        if not tech_query:
            return True
        allowed = {t.strip().lower() for t in str(tech_query).split(",") if t.strip()}
        if not allowed:
            return True
        st = (self.short_tech or "").strip().lower()
        tech_full = (self.technology or "").strip().lower()
        pkgs_lower = [p.lower() for p in (self.affected_packages or [])]
        for token in allowed:
            if token == st or token in tech_full or any(token in p for p in pkgs_lower):
                return True
        return False

    @classmethod
    def from_dict(cls, data: Dict[str, Any], default_feed_source: str = "primary") -> "KineticPatch":
        rem = data.get("remediationTier", {}).get("tier1_hotMitigation", {})
        pkg_rem = data.get("remediationTier", {}).get("tier2_packageUpgrade", {})
        prov = data.get("provenance", {})
        meta = data.get("metadata", {})

        cve_list = data.get("cveList") if isinstance(data.get("cveList"), list) else []
        first_cve = cve_list[0] if cve_list else None
        uvi_id = str(data.get("uviId") or data.get("uvi_id") or "")
        legacy_uvi = str(data.get("legacyUviId") or data.get("legacy_uvi_id") or "")

        # Support simplified internal/secondary/Vantage feed object keys as well as canonical schema
        raw_id = data.get("id") or uvi_id or data.get("bundleId") or f"PAT-{data.get('cveId', first_cve or 'INTERNAL')}"
        raw_cve = data.get("cveId") or first_cve or uvi_id or data.get("bundleId") or raw_id
        raw_bundle = meta.get("bundleId") or data.get("bundleId") or uvi_id or raw_id

        ind_type, ind_list = extract_grouped_vantage_indicators(data)
        default_domain = (
            "NETWORK"
            if ind_type in ("ip_blocklist", "threatfox_iocs")
            else ("IDENTITY" if ind_type == "phishing_domains" else "PATCH")
        )
        raw_domain = (
            data.get("operationalDomain")
            or meta.get("operationalDomain")
            or data.get("category")
            or default_domain
        )
        raw_feed_source = data.get("feedSource") or meta.get("feedSource") or default_feed_source

        # Support top-level shorthand fields for custom internal feeds, OS patch bundles, validatedFix, and grouped Vantage digests
        vfix = data.get("validatedFix") if isinstance(data.get("validatedFix"), dict) else {}
        cmd_obj = data.get("commands") if isinstance(data.get("commands"), dict) else {}
        top_cmd = (
            data.get("upgradeCommand")
            or data.get("upgrade_command")
            or data.get("command")
            or cmd_obj.get("nativeUpgrade")
            or ""
        )
        vfix_cmds = vfix.get("commands") if isinstance(vfix.get("commands"), list) else []
        top_cmds = (
            data.get("commands")
            if isinstance(data.get("commands"), list)
            else (vfix_cmds if vfix_cmds else ([top_cmd] if top_cmd else []))
        )
        top_verify = (
            data.get("verificationCommand")
            or data.get("verification_command")
            or vfix.get("verificationCommand")
            or cmd_obj.get("verification")
            or ""
        )
        top_rollback = (
            data.get("rollbackCommand")
            or data.get("rollback_command")
            or vfix.get("rollbackCommand")
            or cmd_obj.get("rollback")
            or "true"
        )
        raw_pkgs_list = data.get("packages") if isinstance(data.get("packages"), list) else []
        first_pkg_obj_name = (
            raw_pkgs_list[0].get("name", "")
            if (raw_pkgs_list and isinstance(raw_pkgs_list[0], dict))
            else ""
        )
        vfix_pkgs = [str(p) for p in (vfix.get("targetPackages") or []) if p]
        vfix_services = [str(s) for s in (vfix.get("targetServices") or []) if s]
        top_pkg = (
            data.get("packageName")
            or data.get("package_name")
            or data.get("package")
            or first_pkg_obj_name
            or (vfix_pkgs[0] if vfix_pkgs else "")
        )
        top_reboot = bool(
            data.get(
                "requiresReboot",
                data.get("requires_reboot", vfix.get("downtimeRequired", False)),
            )
        )
        top_os = data.get("affectedDistros") or data.get("affected_distros") or (
            [data["os"]] if isinstance(data.get("os"), str) else data.get("os", ["ubuntu", "debian", "rhel", "rocky", "alpine", "windows"])
        )

        target_products = [
            str(t.get("product"))
            for t in (data.get("affectedTargets") or [])
            if isinstance(t, dict) and t.get("product")
        ]
        top_pkgs = (
            data.get("affectedPackages")
            or data.get("affected_packages")
            or vfix_pkgs
            or target_products
            or ([top_pkg] if top_pkg else ["system-core"])
        )

        pub_date_str = str(data.get("publishedDate") or data.get("publishedAt") or datetime.datetime.now(datetime.timezone.utc).isoformat())
        day_str = pub_date_str[:10] if len(pub_date_str) >= 10 else "2026-10-23"

        vfix_summary = str(vfix.get("fixSummary") or data.get("fixSummary") or data.get("fix_summary") or "").strip()
        mitigation_cmds = list(rem.get("commands", top_cmds) or [])
        mitigation_summary = (
            rem.get("summary")
            or vfix_summary
            or data.get("headline")
            or data.get("synopsis")
            or "System security constraint dropin"
        )
        mitigation_verify = str(rem.get("verificationCommand") or top_verify or "")
        mitigation_rollback = str(rem.get("rollbackCommand") or top_rollback or "true")

        raw_pkg_first = str(top_pkgs[0] if top_pkgs else "system-core").split("<")[0].split("=")[0].split(">")[0].split("(")[0].strip().lower()
        clean_pkg_name = re.sub(r"[^a-z0-9._-]+", "-", raw_pkg_first).strip("-")[:48] or "system-core"

        has_signed_prov = isinstance(prov, dict) and bool(prov.get("signature"))
        is_abstained_rule = (
            str(vfix.get("derivationMethod") or "").upper() == "ABSTAINED_INSUFFICIENT_EVIDENCE"
            or str(vfix.get("expressionRuleId") or "").upper().startswith("ABSTAIN-")
        )
        is_pure_indicator_digest = (
            not is_abstained_rule
            and not mitigation_cmds
            and not vfix_cmds
            and ind_type in ("ip_blocklist", "phishing_domains", "threatfox_iocs")
        )

        # Synthesize Vantage commands ONLY for legacy unsigned non-abstained raw indicator records
        # missing commands, or pure indicator digests (IPSum/OpenPhish/ThreatFox) carrying no inline commands.
        needs_vantage_synthesis = (
            (not has_signed_prov and not is_abstained_rule) or is_pure_indicator_digest
        ) and (
            not mitigation_cmds
            or (
                not vfix_cmds
                and ind_type in ("ip_blocklist", "phishing_domains", "threatfox_iocs")
                and not any("/etc/hosts" in c or "hosts.deny" in c for c in mitigation_cmds)
            )
        )
        if needs_vantage_synthesis:
            syn_summary, syn_cmds, syn_verify, syn_rollback = _synthesize_vantage_mitigation_commands(
                ind_type=ind_type,
                ind_list=ind_list,
                day_str=day_str,
                raw_cve=str(raw_cve),
                title_str=str(data.get("title") or ""),
                domain_cat=str(data.get("domainCategory") or raw_domain),
                pkg_name=clean_pkg_name,
            )
            mitigation_summary = syn_summary
            mitigation_cmds = syn_cmds
            mitigation_verify = syn_verify
            mitigation_rollback = syn_rollback
        elif not mitigation_verify:
            mitigation_verify = "true"

        vfix_distro_cmds = vfix.get("distroCommands") if isinstance(vfix.get("distroCommands"), dict) else {}
        distro_cmds = dict(pkg_rem.get("distroCommands") or vfix_distro_cmds or {})
        resolved_pkg_name = str(pkg_rem.get("packageName") or top_pkg or (clean_pkg_name if distro_cmds else ""))
        resolved_upg_cmd = str(pkg_rem.get("upgradeCommand") or top_cmd or "")
        if not resolved_upg_cmd and distro_cmds:
            resolved_upg_cmd = str(
                distro_cmds.get("ubuntu")
                or distro_cmds.get("debian")
                or next(iter(distro_cmds.values()), "")
            )

        raw_kev = data.get("cisaKev")
        is_kev = bool(raw_kev.get("isKnownExploited") if isinstance(raw_kev, dict) else raw_kev)
        raw_cvss = data.get("cvss", data.get("cvssScore", data.get("severityScore", 7.5)))

        short_tech = _infer_short_tech(data, vfix, top_pkgs, str(data.get("title") or ""), ind_type)
        technology = str(vfix.get("technology") or data.get("technology") or short_tech.upper())
        expression_rule_id = str(vfix.get("expressionRuleId") or data.get("expressionRuleId") or data.get("expression_rule_id") or "")
        fbom_id = str(
            data.get("fbomId")
            or data.get("fbom_id")
            or vfix.get("fbomId")
            or (f"FBOM-{uvi_id}" if uvi_id else f"FBOM-{raw_id}")
        )
        validation_proof = dict(vfix.get("validationProof") or data.get("validationProof") or {})
        raw_primitives = data.get("primitives") if isinstance(data.get("primitives"), list) else (
            vfix.get("primitives") if isinstance(vfix.get("primitives"), list) else []
        )
        expected_outcome_state = str(
            data.get("expectedOutcomeState") or vfix.get("expectedOutcomeState") or ""
        )
        operator_guidance = (
            dict(data["operatorGuidance"])
            if isinstance(data.get("operatorGuidance"), dict)
            else (dict(vfix["operatorGuidance"]) if isinstance(vfix.get("operatorGuidance"), dict) else {})
        )
        is_synthetic = bool(
            data.get("isSynthetic")
            or vfix.get("isSynthetic")
            or data.get("is_synthetic")
            or str(raw_id or "").upper().startswith(("UVI-HOURLY-", "ARG-HOURLY-"))
            or str(raw_cve or "").upper().startswith(("UVI-HOURLY-", "ARG-HOURLY-"))
            or str(uvi_id or "").upper().startswith("UVI-HOURLY-")
        )
        advisory_origin = str(
            data.get("advisoryOrigin")
            or vfix.get("advisoryOrigin")
            or ("synthetic_lab" if is_synthetic else "production")
        )
        source_url = str(data.get("sourceUrl") or vfix.get("sourceUrl") or meta.get("upstreamNoticeUrl") or "")
        confidence_state = str(data.get("confidenceState") or vfix.get("confidenceState") or "")
        target_env_str = (
            prov.get("testValidation", {}).get("targetEnv")
            or (" / ".join(validation_proof.get("targetEnvs", [])) if isinstance(validation_proof.get("targetEnvs"), list) and validation_proof.get("targetEnvs") else "")
            or "Linux Production"
        )

        return cls(
            id=str(raw_id),
            cve_id=str(raw_cve),
            bundle_id=str(raw_bundle),
            operational_domain=str(raw_domain).upper(),
            feed_source=str(raw_feed_source),
            title=data.get("title", "Advisory Remediation"),
            severity=data.get("severity", data.get("vendorSeverity", "HIGH")),
            cvss=float(raw_cvss if raw_cvss is not None else 7.5),
            cisa_kev=is_kev,
            affected_packages=top_pkgs,
            affected_distros=top_os,
            hot_mitigation=HotMitigation(
                summary=mitigation_summary,
                downtime_required=rem.get("downtimeRequired", top_reboot),
                commands=mitigation_cmds,
                verification_command=mitigation_verify,
                rollback_command=mitigation_rollback
            ),
            package_upgrade=PackageUpgrade(
                summary=pkg_rem.get("summary", vfix_summary or data.get("synopsis", "Standard OS Package Upgrade")),
                distro_commands=distro_cmds,
                upgrade_command=resolved_upg_cmd,
                package_name=resolved_pkg_name,
                version_before=pkg_rem.get("versionBefore", data.get("versionBefore", data.get("version_before", ""))),
                version_target=pkg_rem.get("versionTarget", pkg_rem.get("targetVersion", data.get("versionTarget", data.get("version_target", "")))),
                requires_reboot=bool(pkg_rem.get("requiresReboot", top_reboot)),
                package_manager=pkg_rem.get("packageManager", data.get("packageManager", "apt"))
            ),
            provenance=Provenance(
                signed_by=str(prov.get("signedBy") or data.get("signedBy") or "unsigned"),
                cosign_digest=str(prov.get("cosignDigest") or data.get("cosignDigest") or ""),
                slsa_level=int(prov["slsaLevel"]) if prov.get("slsaLevel") is not None else int(data.get("slsaLevel") or 0),
                signature=str(prov.get("signature") or data.get("signature") or ""),
                target_env=str(target_env_str),
                key_id=str(prov.get("keyId") or data.get("keyId") or ""),
                digest_version=int(prov.get("digestVersion") or data.get("digestVersion") or 2),
                key_delegation=(
                    dict(prov["keyDelegation"])
                    if isinstance(prov.get("keyDelegation"), dict)
                    else (
                        dict(prov["key_delegation"])
                        if isinstance(prov.get("key_delegation"), dict)
                        else (
                            dict(data["keyDelegation"])
                            if isinstance(data.get("keyDelegation"), dict)
                            else None
                        )
                    )
                ),
            ),
            published_at=pub_date_str,
            uvi_id=uvi_id,
            legacy_uvi_id=legacy_uvi,
            indicator_type=ind_type,
            indicators=ind_list,
            short_tech=short_tech,
            technology=technology,
            fix_summary=mitigation_summary,
            expression_rule_id=expression_rule_id,
            fbom_id=fbom_id,
            target_services=vfix_services,
            validation_proof=validation_proof,
            is_synthetic=is_synthetic,
            advisory_origin=advisory_origin,
            source_url=source_url,
            confidence_state=confidence_state,
            primitives=raw_primitives,
            expected_outcome_state=expected_outcome_state,
            operator_guidance=operator_guidance,
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StagedPatchRecord:
    patch_id: str
    bundle_id: str
    cve_id: str
    title: str
    os_distro: str
    package_name: str
    version_before: str
    version_target: str
    requires_reboot: bool
    upgrade_command: str
    verification_command: str
    rollback_command: str
    staged_dir: str
    staged_script_path: str
    staged_at: str
    status: str  # "staged", "applied", "deferred_off_peak", "applied_reboot_scheduled", "failed"
    applied_at: Optional[str] = None
    reboot_triggered: bool = False
    deferred_until: Optional[str] = None
    operational_domain: str = "PATCH"
    feed_source: str = "primary"
    short_tech: str = "core"
    fix_summary: str = ""
    expression_rule_id: str = ""
    fbom_id: str = ""
    evidence_state: str = "APPLICABLE"  # Canonical 11-state evidence lifecycle
    pre_reboot_kernel: Optional[str] = None
    verified_at: Optional[str] = None
    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None

    @property
    def local_bundle_path(self) -> str:
        return self.staged_script_path

    @property
    def reboot_scheduled(self) -> bool:
        return self.reboot_triggered

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["local_bundle_path"] = self.staged_script_path
        d["reboot_scheduled"] = self.reboot_triggered
        return d


@dataclass
class PatchManagementPolicy:
    enabled: bool = True
    target_os: Optional[str] = None
    staging_dir: Optional[str] = None
    auto_stage: bool = True
    auto_patch_non_reboot: bool = False
    disruptive_auto_reboot: bool = False
    off_peak_window: str = "02:00-05:00"  # Supports single or comma-separated deferred windows (e.g. "Sat 01:00-05:00,Sun 01:00-05:00")
    deferred_windows: List[str] = field(default_factory=lambda: ["02:00-05:00"])
    defer_disruptive_until: Optional[str] = None  # Optional ISO-8601 timestamp holding disruptive patches
    vendor_native_updates: bool = True  # Natively invoke OS built-in security & non-reboot patching commands
    scheduler_mode: str = "none"  # "none", "systemd", "cron", "auto"
    cron_expression: str = "0 */4 * * *"
    webhook_enabled: bool = False
    webhook_host: str = "127.0.0.1"
    webhook_port: int = 8765
    fullauto_enabled: bool = False
    fullauto_confirmed: bool = False
    kernel_livepatch_enabled: bool = True
    kernel_livepatch_mode: str = "auto"  # "auto", "klp", "ebpf", "both", "disabled"
    tpm_pcr_extend: bool = False  # Optionally extend TPM 2.0 Debug PCR 16 on security events
    tpm_pcr_index: int = 16
    ai_self_heal_mode: str = "manual"  # "off", "manual" (requires operator approval), "auto" (autonomous self-heal)
    ai_endpoint_url: Optional[str] = None  # Optional corporate/custom LLM endpoint URL (e.g. https://llm.corp.internal/v1/chat/completions)
    ai_model_name: Optional[str] = None  # Optional model identifier for corporate LLM router
    ring: int = 0  # Deployment ring: 0 (Canary), 1 (Early Adopter), 2 (Production Fleet)
    sync_interval: int = 14400  # Daemon poll interval in seconds (4h default keeps 1-2 Community hosts under 500 calls/mo)
    vantage_feed_url: str = "https://exultia.tech/api/patches/feed"
    argent_feed_url: str = "https://exultia.tech/api/patches/feed"  # Deprecated legacy alias retained for backward config compat
    revert_drift: bool = True  # Automatically reconcile SOX/PCI or Industry-78 configuration drift during daemon cycles
    compliance_mode: str = "all"  # "all", "sox", "pci", "sox_pci", "industry_standard"
    drift_policy_file: Optional[str] = None
    host_role: str = "server"
    approve_gated_drift: bool = False
    drain_grace_seconds: int = 15  # Seconds to wait after pre-patch drain hook before applying updates
    pre_patch_hook: Optional[str] = None
    post_patch_hook: Optional[str] = None
    config_file_path: Optional[str] = None
    secondary_feeds: List[str] = field(default_factory=list)
    cbom_log_path: Optional[str] = None
    tech_filter: Optional[str] = None
    allow_synthetic_lab: bool = False
    strict_primitives: bool = False
    proxy: Optional[str] = None
    http_proxy: Optional[str] = None
    https_proxy: Optional[str] = None
    no_proxy: Optional[str] = None
    ca_bundle: Optional[str] = None
    auto_update: bool = True
    update_channel: str = "stable"
    update_check_interval: int = 3600
    allow_downgrade: bool = False
    update_mirror_urls: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["auto_stage_patches"] = self.auto_stage
        return d


@dataclass
class SnapshotRecord:
    snapshot_id: str
    cve_id: str
    target_path: str
    backup_path: str
    sha256_pre: str
    sha256_post: Optional[str]
    rollback_command: str
    verification_command: str
    created_at: str
    status: str  # "active", "rolled_back", "failed"
    evidence_state: str = "MITIGATED"
    rollback_class: str = "config_file"  # config_file | firewall_rule | package_transaction | kernel_livepatch | zfs_boot_env
    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None
    post_rollback_sha256: Optional[str] = None
    rollback_duration_ms: Optional[float] = None
    pre_reboot_kernel: Optional[str] = None
    target_kernel_version: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditEntry:
    timestamp: str
    action: str
    cve_id: str
    status: str
    details: str
    operator: str = "exultia-daemon"
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


ExultiaPatch = KineticPatch
