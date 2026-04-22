# impacket_adcs/structures.py
#
# Data structures for AD CS enumeration results.
# Follows Impacket's pattern of clean dataclass-style containers
# to keep parsing logic separate from business logic.

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from .constants import ESCVulnClass


# ---------------------------------------------------------------------------
# Certificate Template
# ---------------------------------------------------------------------------

@dataclass
class CertificateTemplate:
    """
    Parsed representation of a pKICertificateTemplate LDAP object.
    All attributes map 1-to-1 with LDAP attribute names.
    """
    name: str                           # cn
    display_name: str = ""              # displayName
    oid: str = ""                       # msPKI-Cert-Template-OID
    schema_version: int = 1             # msPKI-Template-Schema-Version
    ekus: List[str] = field(default_factory=list)  # pKIExtendedKeyUsage

    # Key flags (bitmasks — see constants.py CT_FLAG_*)
    enrollment_flags: int = 0           # msPKI-Enrollment-Flag
    name_flags: int = 0                 # msPKI-Certificate-Name-Flag
    private_key_flags: int = 0          # msPKI-Private-Key-Flag

    # Authorization controls
    ra_signatures_required: int = 0     # msPKI-RA-Signature
    ra_application_policies: List[str] = field(default_factory=list)
    cert_policies: List[str] = field(default_factory=list)

    # Validity
    validity_period: Optional[bytes] = None     # pKIExpirationPeriod (encoded)
    renewal_period: Optional[bytes] = None      # pKIOverlapPeriod (encoded)

    # ACL (raw bytes from nTSecurityDescriptor)
    security_descriptor: Optional[bytes] = None
    acl_entries: List[Dict[str, Any]] = field(default_factory=list)  # parsed ACEs

    # Raw LDAP attributes (for debugging / extensibility)
    raw: Dict[str, Any] = field(default_factory=dict)

    # Detected vulnerabilities (populated by Analyzer)
    vulnerabilities: List[str] = field(default_factory=list)

    def is_vulnerable(self) -> bool:
        return len(self.vulnerabilities) > 0

    def summary(self) -> str:
        vuln_str = ", ".join(self.vulnerabilities) if self.vulnerabilities else "None"
        return (
            f"Template: {self.name!r:40s} | "
            f"Schema v{self.schema_version} | "
            f"Vulns: [{vuln_str}]"
        )


# ---------------------------------------------------------------------------
# Certificate Authority (Enrollment Service)
# ---------------------------------------------------------------------------

@dataclass
class CertificateAuthority:
    """
    Parsed representation of a pKIEnrollmentService LDAP object.
    Represents an issuing CA accessible for enrollment.
    """
    name: str                           # cn
    dns_name: str = ""                  # dNSHostName
    ca_subject: str = ""                # Subject DN of CA certificate
    domain: str = ""

    # CA certificate (raw DER bytes and parsed fields)
    ca_cert_raw: Optional[bytes] = None
    ca_cert_subject: str = ""
    ca_cert_serial: str = ""
    ca_cert_thumbprint: str = ""
    ca_cert_not_before: str = ""
    ca_cert_not_after: str = ""
    ca_cert_public_key_algo: str = ""

    # Templates published on this CA
    enabled_templates: List[str] = field(default_factory=list)

    # Flags / configuration
    ca_flags: int = 0
    edit_flags: int = 0                 # EDITF_* bitmask (ESC6 check)
    user_specified_san: bool = False    # True when EDITF_ATTRIBUTESUBJECTALTNAME2 is set

    # Web enrollment endpoints
    web_endpoints: List[str] = field(default_factory=list)  # http://CA/certsrv, etc.

    # ACL
    security_descriptor: Optional[bytes] = None
    acl_entries: List[Dict[str, Any]] = field(default_factory=list)

    # Raw LDAP
    raw: Dict[str, Any] = field(default_factory=dict)

    # Detected vulnerabilities
    vulnerabilities: List[str] = field(default_factory=list)

    def enrollment_url(self, protocol: str = "http") -> str:
        return f"{protocol}://{self.dns_name}/certsrv/"

    def summary(self) -> str:
        vuln_str = ", ".join(self.vulnerabilities) if self.vulnerabilities else "None"
        return (
            f"CA: {self.name!r:40s} | "
            f"Host: {self.dns_name:30s} | "
            f"Templates: {len(self.enabled_templates):3d} | "
            f"Vulns: [{vuln_str}]"
        )


# ---------------------------------------------------------------------------
# ACE (Access Control Entry) after parsing
# ---------------------------------------------------------------------------

@dataclass
class ACEEntry:
    """
    Parsed ACE extracted from an nTSecurityDescriptor.
    """
    sid: str                    # e.g. "S-1-5-21-..."
    sid_name: str = ""          # Resolved account name if available
    ace_type: str = ""          # ALLOW / DENY
    rights: int = 0             # Bitmask of ADS_RIGHT_*
    object_type: str = ""       # GUID (for object ACEs)
    is_inherited: bool = False

    def has_right(self, right_mask: int) -> bool:
        return bool(self.rights & right_mask)


# ---------------------------------------------------------------------------
# Vulnerability Finding
# ---------------------------------------------------------------------------

@dataclass
class VulnerabilityFinding:
    """
    A structured vulnerability record, analogous to a pentest finding.
    """
    vuln_class: str                     # ESCVulnClass.*
    severity: str                       # CRITICAL / HIGH / MEDIUM / LOW
    title: str
    description: str
    affected_object: str                # Template name, CA name, etc.
    affected_object_type: str           # "template" | "ca" | "pki_object"
    evidence: Dict[str, Any] = field(default_factory=dict)

    # Exploitation details
    attack_vector: str = ""
    prerequisites: List[str] = field(default_factory=list)
    exploit_commands: List[str] = field(default_factory=list)   # PoC commands

    # Defensive context
    mitigation: str = ""
    detection_queries: List[str] = field(default_factory=list)  # e.g. LDAP / SIEM

    def __str__(self) -> str:
        return (
            f"[{self.severity}] {self.vuln_class} — {self.title}\n"
            f"  Affected: {self.affected_object}\n"
            f"  {self.description}\n"
        )


# ---------------------------------------------------------------------------
# Full enumeration result snapshot
# ---------------------------------------------------------------------------

@dataclass
class ADCSSnapshot:
    """
    Complete enumeration result for an AD forest/domain.
    Returned by ADCSEnumerator.enumerate().
    """
    domain: str
    forest: str = ""
    enumerated_by: str = ""     # username used during enumeration

    certificate_authorities: List[CertificateAuthority] = field(default_factory=list)
    certificate_templates: List[CertificateTemplate] = field(default_factory=list)
    findings: List[VulnerabilityFinding] = field(default_factory=list)

    errors: List[str] = field(default_factory=list)

    @property
    def vulnerable_templates(self) -> List[CertificateTemplate]:
        return [t for t in self.certificate_templates if t.is_vulnerable()]

    @property
    def vulnerable_cas(self) -> List[CertificateAuthority]:
        return [ca for ca in self.certificate_authorities if ca.vulnerabilities]

    @property
    def critical_findings(self) -> List[VulnerabilityFinding]:
        return [f for f in self.findings if f.severity == "CRITICAL"]

    def summary(self) -> str:
        lines = [
            f"AD CS Snapshot — Domain: {self.domain}",
            f"  CAs enumerated       : {len(self.certificate_authorities)}",
            f"  Templates enumerated : {len(self.certificate_templates)}",
            f"  Vulnerable templates : {len(self.vulnerable_templates)}",
            f"  Vulnerable CAs       : {len(self.vulnerable_cas)}",
            f"  Total findings       : {len(self.findings)}",
            f"    CRITICAL           : {len(self.critical_findings)}",
        ]
        return "\n".join(lines)
