#!/usr/bin/env python3
# examples/adcs_enum.py
#
# AD CS Enumeration & Analysis Tool
# Impacket-style CLI — mirrors the interface of GetADUsers.py / secretsdump.py
#
# Usage examples:
#
#   # Enumerate with password auth:
#   python adcs_enum.py corp.local/user:Password@dc01.corp.local
#
#   # NTLM hash auth:
#   python adcs_enum.py corp.local/user@dc01.corp.local -hashes :aad3b435b51404eeaad3b435b51404ee
#
#   # Kerberos ticket auth:
#   python adcs_enum.py corp.local/user@dc01.corp.local -k -no-pass
#
#   # Output formats:
#   python adcs_enum.py corp.local/user:Password@dc01.corp.local -output report -format markdown
#
#   # Show only vulnerable templates:
#   python adcs_enum.py corp.local/user:Password@dc01.corp.local -vuln-only
#
#   # JSON output (pipe to jq etc.):
#   python adcs_enum.py corp.local/user:Password@dc01.corp.local -format json -quiet

import sys
import os
import logging
import argparse
import traceback

# Allow running directly from examples/ or from repo root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from impacket import LOG
from impacket.ldap import ldap, ldaptypes
from impacket.krb5.ccache import CCache
from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
from impacket.krb5 import constants

try:
    from impacket_adcs import ADCSEnumerator, ADCSAnalyzer, ADCSReporter
except ImportError:
    print("[-] impacket_adcs not found. Run from the repo root or install the package.")
    sys.exit(1)


BANNER = r"""
  _   ___ ___ ___   ___
 /_\ |   \  / __| |_  )
/ _ \| |) | (__   / /
/_/ \_\___/ \___| /___|   AD CS Enumeration Module (Impacket)
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adcs_enum.py",
        description="Enumerate and analyze Active Directory Certificate Services",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Target format:  [[domain/]username[:password]@]<DC hostname or IP>

Examples:
  adcs_enum.py corp.local/jdoe:Password1@192.168.1.10
  adcs_enum.py corp.local/jdoe@dc01 -hashes :NT_HASH
  adcs_enum.py corp.local/jdoe@dc01 -k -no-pass
        """,
    )

    # Positional: target
    parser.add_argument(
        "target",
        help="[[domain/]username[:password]@]<DC hostname or IP>",
    )

    # Auth options (matching Impacket convention)
    auth_group = parser.add_argument_group("Authentication")
    auth_group.add_argument(
        "-hashes", metavar="LMHASH:NTHASH",
        help="NTLM hashes (LM:NT). Use ':NTHASH' for NT-only.",
        default=None,
    )
    auth_group.add_argument(
        "-no-pass", action="store_true",
        help="Do not prompt for password (use with -k or -hashes)",
    )
    auth_group.add_argument(
        "-k", action="store_true",
        help="Use Kerberos authentication (reads ticket from ccache or KDC)",
    )
    auth_group.add_argument(
        "-aesKey", metavar="AES_KEY",
        help="AES key for Kerberos auth",
        default=None,
    )
    auth_group.add_argument(
        "-dc-ip", metavar="IP",
        help="DC IP address (overrides DNS lookup)",
        default=None,
    )

    # Enumeration options
    enum_group = parser.add_argument_group("Enumeration")
    enum_group.add_argument(
        "-no-templates", action="store_true",
        help="Skip template enumeration (CAs only)",
    )
    enum_group.add_argument(
        "-no-cas", action="store_true",
        help="Skip CA enumeration (templates only)",
    )
    enum_group.add_argument(
        "-template", metavar="NAME",
        help="Enumerate a specific template by name",
        default=None,
    )

    # Output options
    out_group = parser.add_argument_group("Output")
    out_group.add_argument(
        "-output", metavar="FILE",
        help="Write report to this file (without extension)",
        default=None,
    )
    out_group.add_argument(
        "-format", metavar="FORMAT",
        choices=["text", "markdown", "json"],
        help="Output format: text (default), markdown, json",
        default="text",
    )
    out_group.add_argument(
        "-vuln-only", action="store_true",
        help="Show only vulnerable templates/CAs",
    )
    out_group.add_argument(
        "-quiet", action="store_true",
        help="Suppress banner and progress messages (clean output)",
    )
    out_group.add_argument(
        "-debug", action="store_true",
        help="Enable debug logging",
    )

    return parser


def parse_target(target: str):
    """
    Parse an Impacket-style target string.
    Returns (domain, username, password, remote_host)
    """
    import re
    # Pattern: [[domain/]user[:pass]@]host
    m = re.match(
        r"(?:(?:([^/@:]+)/)?([^:@]+)(?::([^@]*))?@)?(.+)$",
        target,
    )
    if not m:
        raise ValueError(f"Cannot parse target: {target!r}")
    domain, username, password, host = m.groups()
    return (
        domain   or "",
        username or "",
        password or "",
        host,
    )


def connect_ldap(
    domain: str,
    username: str,
    password: str,
    host: str,
    lm_hash: str = "",
    nt_hash: str = "",
    use_kerberos: bool = False,
    aes_key: str = "",
    dc_ip: str = "",
) -> ldap.LDAPConnection:
    """
    Establish an authenticated LDAP connection.
    Supports: password, NTLM hash, Kerberos.
    """
    target_host = dc_ip or host
    base_dn = ",".join(f"DC={p}" for p in domain.split(".")) if domain else ""
    ldap_url = f"ldap://{target_host}"

    LOG.info("[*] Connecting to %s", ldap_url)
    conn = ldap.LDAPConnection(ldap_url, base_dn, target_host)

    if use_kerberos:
        conn.kerberosLogin(
            username, password, domain, lm_hash, nt_hash,
            aes_key, kdcHost=dc_ip or None,
        )
    else:
        conn.login(username, password, domain, lm_hash, nt_hash)

    LOG.info("[+] LDAP authenticated as %s\\%s", domain, username)
    return conn


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    # Logging setup
    if args.debug:
        logging.basicConfig(level=logging.DEBUG)
    elif args.quiet:
        logging.basicConfig(level=logging.WARNING)
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(message)s",
        )

    if not args.quiet:
        print(BANNER)

    # Parse credentials
    domain, username, password, host = parse_target(args.target)

    lm_hash = ""
    nt_hash = ""
    if args.hashes:
        parts = args.hashes.split(":")
        lm_hash = parts[0] if len(parts) > 1 else ""
        nt_hash = parts[-1]

    if not password and not args.no_pass and not nt_hash and not args.k:
        import getpass
        password = getpass.getpass(f"Password for {domain}/{username}: ")

    if not domain:
        parser.error("Domain is required. Use: DOMAIN/user:pass@host")

    # Connect
    try:
        conn = connect_ldap(
            domain=domain,
            username=username,
            password=password,
            host=host,
            lm_hash=lm_hash,
            nt_hash=nt_hash,
            use_kerberos=args.k,
            aes_key=args.aesKey or "",
            dc_ip=args.dc_ip or "",
        )
    except Exception as exc:
        LOG.error("[-] LDAP connection failed: %s", exc)
        if args.debug:
            traceback.print_exc()
        sys.exit(1)

    # Enumerate
    LOG.info("[*] Starting AD CS enumeration...")
    enumerator = ADCSEnumerator(conn, domain)
    snapshot = enumerator.enumerate()
    snapshot.enumerated_by = f"{domain}\\{username}"

    # Single template mode
    if args.template:
        LOG.info("[*] Fetching specific template: %s", args.template)
        tmpl = enumerator.get_template_by_name(args.template)
        if tmpl:
            snapshot.certificate_templates = [tmpl]
        else:
            LOG.error("[-] Template '%s' not found.", args.template)
            sys.exit(1)

    # Filter by scope
    if args.no_templates:
        snapshot.certificate_templates = []
    if args.no_cas:
        snapshot.certificate_authorities = []

    # Analyze
    LOG.info("[*] Running vulnerability analysis...")
    analyzer = ADCSAnalyzer()
    analyzer.analyze(snapshot)

    # Filter vuln-only
    if args.vuln_only:
        snapshot.certificate_templates = snapshot.vulnerable_templates
        snapshot.certificate_authorities = snapshot.vulnerable_cas

    # Report
    reporter = ADCSReporter(snapshot)

    fmt = args.format

    if args.output:
        ext_map = {"text": ".txt", "markdown": ".md", "json": ".json"}
        out_path = args.output + ext_map.get(fmt, ".txt")
        reporter.save(out_path, fmt=fmt)
    else:
        if fmt == "text":
            print(reporter.to_text())
        elif fmt == "markdown":
            print(reporter.to_markdown())
        elif fmt == "json":
            print(reporter.to_json())

    # Exit code: 1 if critical findings, 0 otherwise
    critical_count = len(snapshot.critical_findings)
    if critical_count > 0:
        LOG.warning(
            "\n[!] %d CRITICAL finding(s) identified. Immediate remediation required.",
            critical_count,
        )
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
