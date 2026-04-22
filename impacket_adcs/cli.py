# impacket_adcs/cli.py
#
# Entry point for the 'adcs-enum' console script installed by pip.
# Self-contained — does not depend on examples/ being importable.
#
# After 'pip install impacket-adcs', users run:
#   adcs-enum corp.local/user:Password@dc01

import sys
import os
import logging
import argparse
import traceback
import getpass

from impacket_adcs import ADCSEnumerator, ADCSAnalyzer, ADCSReporter

BANNER = r"""
  _   ___ ___ ___   ___
 /_\ |   \  / __| |_  )
/ _ \| |) | (__   / /
/_/ \_\___/ \___| /___|   AD CS Enumeration Module
"""


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="adcs-enum",
        description="Enumerate and analyze Active Directory Certificate Services",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Target format:  [[domain/]username[:password]@]<DC hostname or IP>

Examples:
  adcs-enum corp.local/jdoe:Password1@192.168.1.10
  adcs-enum corp.local/jdoe@dc01 -hashes :NT_HASH
  adcs-enum corp.local/jdoe@dc01 -k -no-pass
        """,
    )
    parser.add_argument("target", help="[[domain/]username[:password]@]<DC hostname or IP>")

    auth = parser.add_argument_group("Authentication")
    auth.add_argument("-hashes", metavar="LMHASH:NTHASH", default=None)
    auth.add_argument("-no-pass", action="store_true")
    auth.add_argument("-k", action="store_true", help="Use Kerberos")
    auth.add_argument("-aesKey", metavar="AES_KEY", default=None)
    auth.add_argument("-dc-ip", metavar="IP", default=None)

    out = parser.add_argument_group("Output")
    out.add_argument("-output", metavar="FILE", default=None)
    out.add_argument("-format", metavar="FORMAT", choices=["text", "markdown", "json"], default="text")
    out.add_argument("-vuln-only", action="store_true")
    out.add_argument("-quiet", action="store_true")
    out.add_argument("-debug", action="store_true")
    return parser


def parse_target(target):
    import re
    m = re.match(r"(?:(?:([^/@:]+)/)?([^:@]+)(?::([^@]*))?@)?(.+)$", target)
    if not m:
        raise ValueError(f"Cannot parse target: {target!r}")
    domain, username, password, host = m.groups()
    return (domain or "", username or "", password or "", host)


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(level=logging.DEBUG)
    elif args.quiet:
        logging.basicConfig(level=logging.WARNING)
    else:
        logging.basicConfig(level=logging.INFO, format="%(message)s")

    if not args.quiet:
        print(BANNER)

    domain, username, password, host = parse_target(args.target)

    lm_hash, nt_hash = "", ""
    if args.hashes:
        parts = args.hashes.split(":")
        lm_hash = parts[0] if len(parts) > 1 else ""
        nt_hash = parts[-1]

    if not password and not args.no_pass and not nt_hash and not args.k:
        password = getpass.getpass(f"Password for {domain}/{username}: ")

    if not domain:
        parser.error("Domain is required. Use: DOMAIN/user:pass@host")

    try:
        from impacket.ldap import ldap
        base_dn = ",".join(f"DC={p}" for p in domain.split("."))
        target_host = args.dc_ip or host
        conn = ldap.LDAPConnection(f"ldap://{target_host}", base_dn, target_host)
        if args.k:
            conn.kerberosLogin(username, password, domain, lm_hash, nt_hash,
                               args.aesKey or "", kdcHost=args.dc_ip or None)
        else:
            conn.login(username, password, domain, lm_hash, nt_hash)
    except Exception as exc:
        print(f"[-] LDAP connection failed: {exc}")
        if args.debug:
            traceback.print_exc()
        sys.exit(1)

    enumerator = ADCSEnumerator(conn, domain)
    snapshot = enumerator.enumerate()
    snapshot.enumerated_by = f"{domain}\\{username}"

    ADCSAnalyzer().analyze(snapshot)

    if args.vuln_only:
        snapshot.certificate_templates = snapshot.vulnerable_templates
        snapshot.certificate_authorities = snapshot.vulnerable_cas

    reporter = ADCSReporter(snapshot)
    fmt = args.format

    if args.output:
        ext = {"text": ".txt", "markdown": ".md", "json": ".json"}.get(fmt, ".txt")
        reporter.save(args.output + ext, fmt=fmt)
    else:
        if fmt == "text":
            print(reporter.to_text())
        elif fmt == "markdown":
            print(reporter.to_markdown())
        elif fmt == "json":
            print(reporter.to_json())

    sys.exit(1 if snapshot.critical_findings else 0)


if __name__ == "__main__":
    main()
