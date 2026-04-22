# impacket_adcs/reporter.py
#
# Report generator for AD CS enumeration results.
# Produces structured output in text, Markdown, and JSON formats.
#
# Follows the same output pattern as Impacket's secretsdump.py and GetADUsers.py

import json
import logging
from datetime import datetime, timezone
from typing import Optional

from .structures import ADCSSnapshot, VulnerabilityFinding, CertificateTemplate, CertificateAuthority
from .constants import EKU_NAMES, CR_DISP_NAMES, ESCVulnClass

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class ADCSReporter:
    """
    Produces human-readable and machine-readable reports from ADCSSnapshot.
    """

    def __init__(self, snapshot: ADCSSnapshot):
        self._snap = snapshot

    # ------------------------------------------------------------------
    # Text (console-style) report
    # ------------------------------------------------------------------

    def to_text(self) -> str:
        lines = []
        snap = self._snap
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        lines += [
            "=" * 72,
            "  AD CS Enumeration Report",
            f"  Domain  : {snap.domain}",
            f"  Generated: {ts}",
            "=" * 72,
            "",
        ]

        # Summary block
        lines += [snap.summary(), ""]

        # Findings (sorted by severity)
        if snap.findings:
            lines += ["─" * 72, "  VULNERABILITY FINDINGS", "─" * 72, ""]
            sorted_findings = sorted(
                snap.findings,
                key=lambda f: SEVERITY_ORDER.get(f.severity, 99),
            )
            for i, finding in enumerate(sorted_findings, 1):
                lines += self._format_finding_text(i, finding)
        else:
            lines += ["[+] No vulnerability findings identified.", ""]

        # Certificate Authorities
        lines += ["─" * 72, "  CERTIFICATE AUTHORITIES", "─" * 72, ""]
        if snap.certificate_authorities:
            for ca in snap.certificate_authorities:
                lines += self._format_ca_text(ca)
        else:
            lines.append("  (none found)")

        # Certificate Templates
        lines += ["", "─" * 72, "  CERTIFICATE TEMPLATES", "─" * 72, ""]
        if snap.certificate_templates:
            for tmpl in snap.certificate_templates:
                lines += self._format_template_text(tmpl)
        else:
            lines.append("  (none found)")

        # Errors
        if snap.errors:
            lines += ["", "─" * 72, "  ERRORS", "─" * 72]
            for err in snap.errors:
                lines.append(f"  [-] {err}")

        lines += ["", "=" * 72]
        return "\n".join(lines)

    def _format_finding_text(self, index: int, f: VulnerabilityFinding):
        sev_pad = f"[{f.severity}]"
        lines = [
            f"  {index:02d}. {sev_pad:12s} {f.vuln_class} — {f.title}",
            f"      Object    : {f.affected_object} ({f.affected_object_type})",
            f"      Details   : {f.description}",
        ]
        if f.attack_vector:
            lines.append(f"      Vector    : {f.attack_vector}")
        if f.mitigation:
            for mi, mline in enumerate(f.mitigation.splitlines()):
                prefix = "      Mitigation: " if mi == 0 else "                  "
                lines.append(f"{prefix}{mline}")
        lines.append("")
        return lines

    def _format_ca_text(self, ca: CertificateAuthority):
        vuln_str = " [" + ", ".join(ca.vulnerabilities) + "]" if ca.vulnerabilities else ""
        lines = [
            f"  CA Name   : {ca.name}{vuln_str}",
            f"  DNS Host  : {ca.dns_name}",
        ]
        if ca.ca_cert_subject:
            lines.append(f"  Cert Subj : {ca.ca_cert_subject}")
        if ca.ca_cert_thumbprint:
            lines.append(f"  Thumbprint: {ca.ca_cert_thumbprint}")
        if ca.enabled_templates:
            lines.append(f"  Templates : {len(ca.enabled_templates)} published")
        lines.append("")
        return lines

    def _format_template_text(self, tmpl: CertificateTemplate):
        vuln_str = " [" + ", ".join(tmpl.vulnerabilities) + "]" if tmpl.vulnerabilities else ""
        eku_names = [EKU_NAMES.get(e, e) for e in tmpl.ekus]
        lines = [
            f"  Template  : {tmpl.name}{vuln_str}",
            f"  EKUs      : {', '.join(eku_names) or '(none — unrestricted)'}",
            f"  NameFlags : 0x{tmpl.name_flags:08X}  "
            f"EnrollFlags: 0x{tmpl.enrollment_flags:08X}  "
            f"PKFlags: 0x{tmpl.private_key_flags:08X}",
            f"  RA Sigs   : {tmpl.ra_signatures_required}  "
            f"Schema v{tmpl.schema_version}",
            "",
        ]
        return lines

    # ------------------------------------------------------------------
    # Markdown report
    # ------------------------------------------------------------------

    def to_markdown(self) -> str:
        snap = self._snap
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        lines = [
            f"# AD CS Enumeration Report",
            f"",
            f"**Domain:** `{snap.domain}`  ",
            f"**Generated:** {ts}",
            f"",
            f"## Summary",
            f"",
            f"| Metric | Count |",
            f"|--------|-------|",
            f"| Certificate Authorities | {len(snap.certificate_authorities)} |",
            f"| Certificate Templates | {len(snap.certificate_templates)} |",
            f"| Vulnerable Templates | {len(snap.vulnerable_templates)} |",
            f"| Vulnerable CAs | {len(snap.vulnerable_cas)} |",
            f"| Total Findings | {len(snap.findings)} |",
            f"| Critical Findings | {len(snap.critical_findings)} |",
            f"",
        ]

        if snap.findings:
            lines += ["## Vulnerability Findings", ""]
            sorted_findings = sorted(
                snap.findings,
                key=lambda f: SEVERITY_ORDER.get(f.severity, 99),
            )
            for i, f in enumerate(sorted_findings, 1):
                lines += [
                    f"### {i}. [{f.severity}] {f.vuln_class} — {f.title}",
                    f"",
                    f"**Affected:** `{f.affected_object}` ({f.affected_object_type})  ",
                    f"",
                    f"{f.description}",
                    f"",
                ]
                if f.attack_vector:
                    lines += [f"**Attack Vector:**", f"", f"```", f.attack_vector, f"```", f""]
                if f.exploit_commands:
                    lines += [f"**PoC Commands:**", f""]
                    for cmd in f.exploit_commands:
                        lines += [f"```bash", cmd, f"```", f""]
                if f.mitigation:
                    lines += [f"**Mitigation:**", f"", f.mitigation, f""]
                if f.detection_queries:
                    lines += [f"**Detection:**", f""]
                    for q in f.detection_queries:
                        lines += [f"```", q, f"```", f""]

        # CA table
        if snap.certificate_authorities:
            lines += [
                "## Certificate Authorities", "",
                "| Name | DNS Host | Templates | Vulnerabilities |",
                "|------|----------|-----------|-----------------|",
            ]
            for ca in snap.certificate_authorities:
                vuln = ", ".join(ca.vulnerabilities) or "—"
                lines.append(
                    f"| `{ca.name}` | `{ca.dns_name}` | "
                    f"{len(ca.enabled_templates)} | {vuln} |"
                )
            lines.append("")

        # Templates table
        if snap.certificate_templates:
            lines += [
                "## Certificate Templates", "",
                "| Name | Schema | RA Sigs | Vulnerabilities |",
                "|------|--------|---------|-----------------|",
            ]
            for t in snap.certificate_templates:
                vuln = ", ".join(t.vulnerabilities) or "—"
                lines.append(
                    f"| `{t.name}` | v{t.schema_version} | "
                    f"{t.ra_signatures_required} | {vuln} |"
                )
            lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # JSON report
    # ------------------------------------------------------------------

    def to_json(self, indent: int = 2) -> str:
        snap = self._snap

        def finding_to_dict(f: VulnerabilityFinding) -> dict:
            return {
                "vuln_class":         f.vuln_class,
                "severity":           f.severity,
                "title":              f.title,
                "description":        f.description,
                "affected_object":    f.affected_object,
                "affected_object_type": f.affected_object_type,
                "evidence":           f.evidence,
                "attack_vector":      f.attack_vector,
                "prerequisites":      f.prerequisites,
                "exploit_commands":   f.exploit_commands,
                "mitigation":         f.mitigation,
                "detection_queries":  f.detection_queries,
            }

        def ca_to_dict(ca: CertificateAuthority) -> dict:
            return {
                "name":               ca.name,
                "dns_name":           ca.dns_name,
                "ca_cert_subject":    ca.ca_cert_subject,
                "ca_cert_thumbprint": ca.ca_cert_thumbprint,
                "ca_cert_serial":     ca.ca_cert_serial,
                "enabled_templates":  ca.enabled_templates,
                "user_specified_san": ca.user_specified_san,
                "ca_flags":           ca.ca_flags,
                "edit_flags":         ca.edit_flags,
                "web_endpoints":      ca.web_endpoints,
                "vulnerabilities":    ca.vulnerabilities,
            }

        def tmpl_to_dict(t: CertificateTemplate) -> dict:
            return {
                "name":               t.name,
                "display_name":       t.display_name,
                "oid":                t.oid,
                "schema_version":     t.schema_version,
                "ekus":               t.ekus,
                "enrollment_flags":   t.enrollment_flags,
                "name_flags":         t.name_flags,
                "private_key_flags":  t.private_key_flags,
                "ra_signatures":      t.ra_signatures_required,
                "cert_policies":      t.cert_policies,
                "vulnerabilities":    t.vulnerabilities,
            }

        report = {
            "metadata": {
                "domain":       snap.domain,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "enumerated_by": snap.enumerated_by,
            },
            "summary": {
                "cas_total":               len(snap.certificate_authorities),
                "templates_total":         len(snap.certificate_templates),
                "vulnerable_templates":    len(snap.vulnerable_templates),
                "vulnerable_cas":          len(snap.vulnerable_cas),
                "findings_total":          len(snap.findings),
                "findings_critical":       len(snap.critical_findings),
            },
            "findings":                   [finding_to_dict(f) for f in snap.findings],
            "certificate_authorities":    [ca_to_dict(ca) for ca in snap.certificate_authorities],
            "certificate_templates":      [tmpl_to_dict(t) for t in snap.certificate_templates],
            "errors":                     snap.errors,
        }

        return json.dumps(report, indent=indent)

    # ------------------------------------------------------------------
    # File output helpers
    # ------------------------------------------------------------------

    def save(self, output_path: str, fmt: str = "text") -> None:
        """
        Save report to file.

        Parameters
        ----------
        output_path : path to output file
        fmt         : 'text' | 'markdown' | 'json'
        """
        fmt = fmt.lower()
        if fmt == "text":
            content = self.to_text()
        elif fmt in ("markdown", "md"):
            content = self.to_markdown()
        elif fmt == "json":
            content = self.to_json()
        else:
            raise ValueError(f"Unknown format '{fmt}'. Use: text, markdown, json")

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(content)

        logger.info("[+] Report saved: %s (%s)", output_path, fmt)
        print(f"[+] Report saved to: {output_path}")
