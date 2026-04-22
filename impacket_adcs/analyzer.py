# impacket_adcs/analyzer.py
#
# AD CS Vulnerability Analyzer
#
# Implements detection logic for ESC1 through ESC8 vulnerability classes
# as documented in:
#   "Certified Pre-Owned" — Will Schroeder & Lee Christensen, SpecterOps (2021)
#   https://posts.specterops.io/certified-pre-owned-d95910965cd2
#
# Each check is a standalone method to make it easy to extend or override.
# The Analyzer operates purely on already-parsed structures (no LDAP I/O).

import logging
from typing import List, Optional

from .constants import (
    # Name flags
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME,
    # Enrollment flags
    CT_FLAG_PEND_ALL_REQUESTS,
    CT_FLAG_NO_SECURITY_EXTENSION,
    CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF,
    # EKU sets
    AUTHENTICATION_EKUS,
    EKU_ANY_PURPOSE,
    EKU_CERTIFICATE_REQUEST_AGENT,
    # ACL rights
    ADS_RIGHT_DS_WRITE_PROP,
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_WRITE_DAC,
    ADS_RIGHT_WRITE_OWNER,
    ADS_RIGHT_GENERIC_ALL,
    ADS_RIGHT_GENERIC_WRITE,
    # CA flags
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    # ESC classes
    ESCVulnClass,
    # Enrollment rights GUID
    RIGHT_CERTIFICATE_ENROLLMENT,
)
from .structures import (
    CertificateTemplate,
    CertificateAuthority,
    VulnerabilityFinding,
    ACEEntry,
    ADCSSnapshot,
)

logger = logging.getLogger(__name__)

# SIDs that represent privileged groups and should NOT have dangerous
# template/CA permissions without scrutiny
PRIVILEGED_SIDS = {
    "S-1-1-0",          # Everyone
    "S-1-5-11",         # Authenticated Users
    "S-1-5-7",          # Anonymous Logon
    "S-1-5-18",         # SYSTEM — unusual in template DACL
}

# Rights that are dangerous if held by low-privilege principals
DANGEROUS_RIGHTS_MASK = (
    ADS_RIGHT_DS_WRITE_PROP |
    ADS_RIGHT_WRITE_DAC     |
    ADS_RIGHT_WRITE_OWNER   |
    ADS_RIGHT_GENERIC_ALL   |
    ADS_RIGHT_GENERIC_WRITE
)


class ADCSAnalyzer:
    """
    Analyzes an ADCSSnapshot and populates VulnerabilityFindings.

    Usage
    -----
    >>> analyzer = ADCSAnalyzer()
    >>> findings = analyzer.analyze(snapshot)
    >>> for f in findings:
    ...     print(f)
    """

    def analyze(self, snapshot: ADCSSnapshot) -> List[VulnerabilityFinding]:
        """
        Run all ESC checks against the snapshot.
        Populates snapshot.findings and also returns them.
        """
        findings: List[VulnerabilityFinding] = []

        # Template-level checks
        for tmpl in snapshot.certificate_templates:
            findings += self.check_esc1(tmpl)
            findings += self.check_esc2(tmpl)
            findings += self.check_esc3(tmpl)
            findings += self.check_esc4(tmpl)
            findings += self.check_esc9(tmpl)

        # CA-level checks
        for ca in snapshot.certificate_authorities:
            findings += self.check_esc6(ca)
            findings += self.check_esc7(ca)
            findings += self.check_esc8(ca)

        snapshot.findings = findings
        logger.info("[*] Analysis complete. %d finding(s) identified.", len(findings))
        return findings

    # ------------------------------------------------------------------
    # ESC1: Enrollee supplies SAN + auth EKU + low enrollment rights
    # ------------------------------------------------------------------

    def check_esc1(self, tmpl: CertificateTemplate) -> List[VulnerabilityFinding]:
        """
        ESC1 — An enroll-enabled low-privilege user can supply an arbitrary
        Subject Alternative Name (SAN) while the template permits authentication.

        Conditions:
          1. CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT set in msPKI-Certificate-Name-Flag
          2. Template has at least 1 authentication EKU (or EKU_ANY_PURPOSE)
          3. Manager approval NOT required (CT_FLAG_PEND_ALL_REQUESTS not set)
          4. Authorized Signature count == 0
          5. Low-privilege principal (Everyone / Authenticated Users) has
             Enroll or AutoEnroll right on the template DACL
        """
        findings = []

        can_supply_san = bool(
            tmpl.name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or
            tmpl.name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME
        )
        has_auth_eku = bool(
            set(tmpl.ekus) & AUTHENTICATION_EKUS or not tmpl.ekus
        )
        approval_required = bool(tmpl.enrollment_flags & CT_FLAG_PEND_ALL_REQUESTS)
        ra_required = tmpl.ra_signatures_required > 0

        if can_supply_san and has_auth_eku and not approval_required and not ra_required:
            low_priv_enroll = self._low_priv_can_enroll(tmpl.acl_entries)
            if low_priv_enroll:
                finding = VulnerabilityFinding(
                    vuln_class=ESCVulnClass.ESC1,
                    severity="CRITICAL",
                    title="Template allows SAN spoofing for authentication",
                    description=(
                        f"Template '{tmpl.name}' allows an enrollee to specify an arbitrary "
                        f"Subject Alternative Name (UPN/DNS). Combined with an authentication "
                        f"EKU, this enables privilege escalation to any user/computer account "
                        f"including Domain Admins."
                    ),
                    affected_object=tmpl.name,
                    affected_object_type="template",
                    evidence={
                        "name_flags":        hex(tmpl.name_flags),
                        "enrollment_flags":  hex(tmpl.enrollment_flags),
                        "ekus":              tmpl.ekus,
                        "ra_signatures":     tmpl.ra_signatures_required,
                        "low_priv_enroll":   low_priv_enroll,
                    },
                    attack_vector="Certificate Enrollment → arbitrary UPN/SAN in CSR",
                    prerequisites=[
                        "Domain user account",
                        "Network access to enrollment endpoint (RPC or HTTP)",
                    ],
                    exploit_commands=[
                        (
                            f"# Request cert with spoofed UPN for Domain Admin\n"
                            f"certipy req -u user@domain -p 'Password' "
                            f"-ca 'CA-NAME' -template '{tmpl.name}' "
                            f"-upn administrator@domain"
                        ),
                        (
                            f"# Alternatively use Certify.exe:\n"
                            f"Certify.exe request /ca:DC\\CA-NAME /template:{tmpl.name} "
                            f"/altname:administrator"
                        ),
                    ],
                    mitigation=(
                        "1. Remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT from msPKI-Certificate-Name-Flag.\n"
                        "2. Enable manager approval (CT_FLAG_PEND_ALL_REQUESTS).\n"
                        "3. Require Authorized Signature (RA signatures ≥ 1).\n"
                        "4. Restrict enrollment rights to specific privileged groups."
                    ),
                    detection_queries=[
                        (
                            "# LDAP: find templates with dangerous name flag\n"
                            "(&(objectClass=pKICertificateTemplate)"
                            "(msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1))"
                        ),
                        (
                            "# Windows Event ID 4886 — Certificate Services received a certificate request\n"
                            "# Correlate with 4887 (issued) and inspect SAN extension in issued cert"
                        ),
                    ],
                )
                tmpl.vulnerabilities.append(ESCVulnClass.ESC1)
                findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC2: Any Purpose EKU / No EKU
    # ------------------------------------------------------------------

    def check_esc2(self, tmpl: CertificateTemplate) -> List[VulnerabilityFinding]:
        """
        ESC2 — Template has Any Purpose EKU or no EKU at all, making
        the issued certificate usable for any purpose including auth.
        """
        findings = []

        has_any_purpose = EKU_ANY_PURPOSE in tmpl.ekus
        has_no_eku = len(tmpl.ekus) == 0
        approval_required = bool(tmpl.enrollment_flags & CT_FLAG_PEND_ALL_REQUESTS)

        if (has_any_purpose or has_no_eku) and not approval_required:
            low_priv_enroll = self._low_priv_can_enroll(tmpl.acl_entries)
            if low_priv_enroll:
                eku_desc = "Any Purpose EKU" if has_any_purpose else "no EKU (unrestricted)"
                finding = VulnerabilityFinding(
                    vuln_class=ESCVulnClass.ESC2,
                    severity="HIGH",
                    title=f"Template has {eku_desc} — usable for any purpose",
                    description=(
                        f"Template '{tmpl.name}' specifies {eku_desc}. "
                        f"Certificates issued from this template can be used for "
                        f"authentication, code signing, or any other purpose. "
                        f"Can be combined with ESC3 attack path."
                    ),
                    affected_object=tmpl.name,
                    affected_object_type="template",
                    evidence={
                        "ekus":             tmpl.ekus,
                        "any_purpose":      has_any_purpose,
                        "no_eku":           has_no_eku,
                        "approval_required": approval_required,
                    },
                    attack_vector="Enroll certificate → use for Kerberos PKINIT",
                    prerequisites=["Domain user account"],
                    mitigation=(
                        "Replace Any Purpose EKU with a specific EKU appropriate "
                        "for the template's intended use. Never leave EKU empty on "
                        "templates accessible to low-privilege users."
                    ),
                    detection_queries=[
                        "(&(objectClass=pKICertificateTemplate)(pKIExtendedKeyUsage=2.5.29.37.0))",
                    ],
                )
                tmpl.vulnerabilities.append(ESCVulnClass.ESC2)
                findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC3: Enrollment Agent template misuse
    # ------------------------------------------------------------------

    def check_esc3(self, tmpl: CertificateTemplate) -> List[VulnerabilityFinding]:
        """
        ESC3 — Two-step attack:
          Step 1: Enroll in a template with Certificate Request Agent EKU.
          Step 2: Use the agent cert to request a cert on behalf of any user
                  from a template that allows enrollment agent enrollment.
        """
        findings = []

        is_agent_template = EKU_CERTIFICATE_REQUEST_AGENT in tmpl.ekus
        approval_required = bool(tmpl.enrollment_flags & CT_FLAG_PEND_ALL_REQUESTS)
        ra_required = tmpl.ra_signatures_required > 0

        if is_agent_template and not approval_required and not ra_required:
            low_priv_enroll = self._low_priv_can_enroll(tmpl.acl_entries)
            if low_priv_enroll:
                finding = VulnerabilityFinding(
                    vuln_class=ESCVulnClass.ESC3,
                    severity="HIGH",
                    title="Enrollment Agent template accessible to low-privilege users",
                    description=(
                        f"Template '{tmpl.name}' grants the Certificate Request Agent EKU "
                        f"to low-privilege enrollers. An attacker can obtain an enrollment "
                        f"agent certificate and then use it to request certificates on behalf "
                        f"of arbitrary users (including Domain Admins) from templates that "
                        f"permit agent enrollment."
                    ),
                    affected_object=tmpl.name,
                    affected_object_type="template",
                    evidence={
                        "ekus":          tmpl.ekus,
                        "ra_signatures": tmpl.ra_signatures_required,
                    },
                    attack_vector=(
                        "1. Request enrollment agent cert from this template.\n"
                        "2. Use agent cert to enroll on behalf of Domain Admin "
                        "in another auth-capable template."
                    ),
                    prerequisites=["Domain user account"],
                    mitigation=(
                        "Restrict enrollment for Enrollment Agent templates to "
                        "dedicated enrollment agent accounts only. "
                        "Enable manager approval on agent templates."
                    ),
                )
                tmpl.vulnerabilities.append(ESCVulnClass.ESC3)
                findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC4: Vulnerable template ACL (write permissions)
    # ------------------------------------------------------------------

    def check_esc4(self, tmpl: CertificateTemplate) -> List[VulnerabilityFinding]:
        """
        ESC4 — A low-privilege principal has write control over a certificate
        template. This allows modification of its attributes (e.g. enabling
        ESC1 conditions) and then subsequent exploitation.
        """
        findings = []

        dangerous_aces = []
        for ace in tmpl.acl_entries:
            if ace.ace_type != "ALLOW":
                continue
            if ace.sid in PRIVILEGED_SIDS:
                if ace.has_right(DANGEROUS_RIGHTS_MASK):
                    dangerous_aces.append(ace)

        if dangerous_aces:
            ace_descriptions = [
                f"{a.sid} ({a.sid_name or 'unresolved'}) — rights: {hex(a.rights)}"
                for a in dangerous_aces
            ]
            finding = VulnerabilityFinding(
                vuln_class=ESCVulnClass.ESC4,
                severity="HIGH",
                title="Low-privilege principal has write access to certificate template",
                description=(
                    f"Template '{tmpl.name}' DACL grants write permissions to low-privilege "
                    f"principals. An attacker can modify template attributes (e.g. enable "
                    f"CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) to introduce ESC1 conditions."
                ),
                affected_object=tmpl.name,
                affected_object_type="template",
                evidence={
                    "dangerous_aces": ace_descriptions,
                },
                attack_vector=(
                    "1. Modify template via LDAP (set msPKI-Certificate-Name-Flag).\n"
                    "2. Exploit as ESC1."
                ),
                mitigation=(
                    "Audit and remove write permissions from low-privilege groups on "
                    "all certificate templates. Only CA admins should have write access."
                ),
                detection_queries=[
                    "# Review nTSecurityDescriptor on all pKICertificateTemplate objects",
                    "# Windows Event ID 5136 — A directory service object was modified",
                ],
            )
            tmpl.vulnerabilities.append(ESCVulnClass.ESC4)
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC6: CA allows SAN via EDITF_ATTRIBUTESUBJECTALTNAME2
    # ------------------------------------------------------------------

    def check_esc6(self, ca: CertificateAuthority) -> List[VulnerabilityFinding]:
        """
        ESC6 — The CA has EDITF_ATTRIBUTESUBJECTALTNAME2 set, which means
        ANY template enrollment request can include an arbitrary SAN,
        regardless of the template's name flags.
        This essentially makes every template vulnerable to ESC1-style attacks.
        """
        findings = []

        # edit_flags is populated from certutil or RPC enumeration
        # (not directly in LDAP — requires registry/RPC query in practice)
        if ca.user_specified_san or (ca.edit_flags & EDITF_ATTRIBUTESUBJECTALTNAME2):
            finding = VulnerabilityFinding(
                vuln_class=ESCVulnClass.ESC6,
                severity="CRITICAL",
                title="CA permits user-specified SAN on all enrollment requests",
                description=(
                    f"CA '{ca.name}' has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled. "
                    f"This flag causes the CA to honor the san: attribute in a CSR "
                    f"request for ANY template, bypassing the template's own name flags. "
                    f"Any user who can enroll in ANY authentication-capable template "
                    f"can specify an arbitrary UPN and obtain a cert for a Domain Admin."
                ),
                affected_object=ca.name,
                affected_object_type="ca",
                evidence={
                    "edit_flags":           hex(ca.edit_flags),
                    "user_specified_san":   ca.user_specified_san,
                    "enabled_templates":    ca.enabled_templates,
                },
                attack_vector=(
                    "certipy req -u user@domain -p 'Password' "
                    "-ca 'CA-NAME' -template User "
                    "-upn administrator@domain"
                ),
                prerequisites=["Domain user", "Enrollment right on any CA template"],
                mitigation=(
                    "Run: certutil -config 'CA-HOST\\CA-NAME' -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2\n"
                    "Then restart: net stop certsvc && net start certsvc"
                ),
                detection_queries=[
                    (
                        "# Via certutil:\n"
                        "certutil -config 'CA-HOST\\CA-NAME' -getreg policy\\EditFlags"
                    ),
                    "# Windows Event ID 4899 — CA configuration changed",
                ],
            )
            ca.vulnerabilities.append(ESCVulnClass.ESC6)
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC7: CA ACL misconfiguration
    # ------------------------------------------------------------------

    def check_esc7(self, ca: CertificateAuthority) -> List[VulnerabilityFinding]:
        """
        ESC7 — Low-privilege principal has Manage CA or Manage Certificates
        right on a CA. Allows issuing pending certs or modifying CA config.
        """
        findings = []

        dangerous_aces = [
            ace for ace in ca.acl_entries
            if ace.ace_type == "ALLOW"
            and ace.sid in PRIVILEGED_SIDS
            and ace.has_right(ADS_RIGHT_DS_CONTROL_ACCESS | ADS_RIGHT_GENERIC_ALL)
        ]

        if dangerous_aces:
            ace_descriptions = [
                f"{a.sid} ({a.sid_name or 'unresolved'}) — rights: {hex(a.rights)}"
                for a in dangerous_aces
            ]
            finding = VulnerabilityFinding(
                vuln_class=ESCVulnClass.ESC7,
                severity="HIGH",
                title="Low-privilege principal has elevated CA permissions",
                description=(
                    f"CA '{ca.name}' grants elevated rights (ManageCA / ManageCertificates) "
                    f"to low-privilege groups. This allows an attacker to issue pending "
                    f"certificate requests, modify CA configuration, or enable ESC6."
                ),
                affected_object=ca.name,
                affected_object_type="ca",
                evidence={"dangerous_aces": ace_descriptions},
                attack_vector=(
                    "1. Exploit ManageCA to enable EDITF_ATTRIBUTESUBJECTALTNAME2 (→ ESC6).\n"
                    "2. Exploit ManageCertificates to approve pending requests for arbitrary users."
                ),
                mitigation="Restrict ManageCA and ManageCertificates to CA Admins only.",
            )
            ca.vulnerabilities.append(ESCVulnClass.ESC7)
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC8: NTLM relay to HTTP AD CS web enrollment
    # ------------------------------------------------------------------

    def check_esc8(self, ca: CertificateAuthority) -> List[VulnerabilityFinding]:
        """
        ESC8 — Web enrollment endpoint (certsrv) accepts NTLM authentication
        over HTTP, enabling NTLM relay attacks. An attacker can coerce auth
        from a privileged machine account and relay it to obtain a certificate.
        """
        findings = []

        http_endpoints = [
            ep for ep in ca.web_endpoints
            if ep.startswith("http://")
        ]

        if http_endpoints:
            # We flag this as informational if we know the CA has a web endpoint
            # since HTTP (non-TLS) certsrv is the default and relay-able
            endpoint = http_endpoints[0] if http_endpoints else f"http://{ca.dns_name}/certsrv/"
            finding = VulnerabilityFinding(
                vuln_class=ESCVulnClass.ESC8,
                severity="HIGH",
                title="HTTP Web Enrollment endpoint may be vulnerable to NTLM relay",
                description=(
                    f"CA '{ca.name}' appears to have a web enrollment endpoint "
                    f"({endpoint}). If it accepts NTLM over HTTP (not HTTPS + EPA), "
                    f"an attacker can relay machine account NTLM authentication "
                    f"to this endpoint to obtain a domain controller certificate, "
                    f"enabling full domain compromise via PKINIT or Pass-the-Certificate."
                ),
                affected_object=ca.name,
                affected_object_type="ca",
                evidence={
                    "web_endpoints":      ca.web_endpoints,
                    "inferred_endpoint":  endpoint,
                },
                attack_vector=(
                    "1. Set up ntlmrelayx targeting http://CA/certsrv/certfnsh.asp.\n"
                    "2. Coerce authentication from DC$ using PetitPotam/PrinterBug.\n"
                    "3. Relay to obtain DC$ certificate.\n"
                    "4. Use certificate for PKINIT → get NT hash of DC$.\n"
                    "5. DCSync or Silver/Golden Ticket."
                ),
                prerequisites=[
                    "Network path to CA web enrollment",
                    "Ability to coerce auth (e.g. PetitPotam on unpatched DC)",
                ],
                mitigation=(
                    "1. Enable HTTPS on certsrv (not just HTTP).\n"
                    "2. Enable Extended Protection for Authentication (EPA) on IIS.\n"
                    "3. Disable NTLM on web enrollment if Kerberos is available.\n"
                    "4. Apply MS-EFSRPC patch (KB5005413) to block PetitPotam."
                ),
                detection_queries=[
                    (
                        "# Check if EPA is enabled:\n"
                        "# IIS Manager → certsrv → Authentication → Windows Auth → Advanced → "
                        "Extended Protection: Require"
                    ),
                ],
            )
            ca.vulnerabilities.append(ESCVulnClass.ESC8)
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # ESC9: No security extension on issued certificate
    # ------------------------------------------------------------------

    def check_esc9(self, tmpl: CertificateTemplate) -> List[VulnerabilityFinding]:
        """
        ESC9 — Template has CT_FLAG_NO_SECURITY_EXTENSION set, meaning the CA
        does not include the szOID_NTDS_CA_SECURITY_EXT (1.3.6.1.4.1.311.25.2)
        extension in issued certs. This extension binds the cert to a specific
        AD account; without it, StrongCertificateBindingEnforcement bypass applies.
        """
        findings = []

        has_no_security_ext = bool(tmpl.enrollment_flags & CT_FLAG_NO_SECURITY_EXTENSION)

        if has_no_security_ext:
            finding = VulnerabilityFinding(
                vuln_class=ESCVulnClass.ESC9,
                severity="MEDIUM",
                title="Template does not include NTDS CA security extension",
                description=(
                    f"Template '{tmpl.name}' has CT_FLAG_NO_SECURITY_EXTENSION set. "
                    f"Certificates issued without the szOID_NTDS_CA_SECURITY_EXT extension "
                    f"are not bound to a specific AD account's objectSid/UPN, enabling "
                    f"account mapping ambiguity attacks when StrongCertificateBindingEnforcement "
                    f"is not in Full Enforcement mode (pre-May 2025 patch state)."
                ),
                affected_object=tmpl.name,
                affected_object_type="template",
                evidence={
                    "enrollment_flags": hex(tmpl.enrollment_flags),
                    "flag_set":         "CT_FLAG_NO_SECURITY_EXTENSION",
                },
                mitigation=(
                    "Remove CT_FLAG_NO_SECURITY_EXTENSION from template enrollment flags.\n"
                    "Ensure domain controllers have KB5014754 applied and "
                    "StrongCertificateBindingEnforcement = 2 in Full Enforcement mode."
                ),
            )
            tmpl.vulnerabilities.append(ESCVulnClass.ESC9)
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _low_priv_can_enroll(acl_entries: List[ACEEntry]) -> List[str]:
        """
        Returns list of low-privilege SIDs that have Enroll or GenericAll rights.
        An empty list means no low-priv enrollment was detected.
        """
        enroll_right_mask = ADS_RIGHT_DS_CONTROL_ACCESS | ADS_RIGHT_GENERIC_ALL
        low_priv_sids = []
        for ace in acl_entries:
            if ace.ace_type == "ALLOW" and ace.sid in PRIVILEGED_SIDS:
                if ace.has_right(enroll_right_mask):
                    low_priv_sids.append(ace.sid)
        return low_priv_sids
