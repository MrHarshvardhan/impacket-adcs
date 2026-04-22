# impacket_adcs/enumerator.py
#
# AD CS Enumerator — LDAP-based discovery of PKI objects.
#
# Queries:
#   - pKIEnrollmentService  (CAs)
#   - pKICertificateTemplate (Templates)
#   - certificationAuthority (root/intermediate CA trust)
#   - NTAuthCertificates     (enterprise trust store)
#
# Protocol references:
#   - [MS-ADTS] section 3.1.1.5 — PKI object classes
#   - [MS-CRTD] section 2.28, 2.27 — template attribute schemas
#   - RFC 5280 — X.509 certificate structure

import logging
import struct
from typing import Optional, List, Tuple

from impacket import LOG
from impacket.ldap import ldap, ldaptypes
from impacket.ldap.ldap import LDAPConnection, LDAPSearchError, SimplePagedResultsControl
from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR

from .constants import (
    LDAP_CA_CONTAINER,
    LDAP_TEMPLATES_CONTAINER,
    LDAP_ENROLLMENT_SERVICES,
    LDAP_NTAuth_CONTAINER,
    LDAP_ATTR_TEMPLATE_NAME,
    LDAP_ATTR_DISPLAY_NAME,
    LDAP_ATTR_PKI_EKU,
    LDAP_ATTR_ENROLLMENT_FLAGS,
    LDAP_ATTR_NAME_FLAGS,
    LDAP_ATTR_PRIVATE_KEY_FLAGS,
    LDAP_ATTR_RA_SIGNATURE,
    LDAP_ATTR_SCHEMA_VERSION,
    LDAP_ATTR_CERT_POLICY,
    LDAP_ATTR_RA_APPLICATION_POLICIES,
    LDAP_ATTR_NT_SECURITY_DESCRIPTOR,
    LDAP_ATTR_DNS_HOST_NAME,
    LDAP_ATTR_CA_CERT,
    LDAP_ATTR_CERT_TEMPLATES,
    LDAP_ATTR_PKI_EXPIRATION_PERIOD,
    LDAP_ATTR_PKI_OVERLAP_PERIOD,
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    ADS_RIGHT_DS_WRITE_PROP,
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_WRITE_DAC,
    ADS_RIGHT_WRITE_OWNER,
    ADS_RIGHT_GENERIC_ALL,
    ADS_RIGHT_GENERIC_WRITE,
)
from .structures import (
    CertificateAuthority,
    CertificateTemplate,
    ACEEntry,
    ADCSSnapshot,
)

logger = logging.getLogger(__name__)


class ADCSEnumerator:
    """
    Enumerates AD CS objects via LDAP.

    Usage
    -----
    >>> from impacket.ldap import ldap
    >>> conn = ldap.LDAPConnection('ldap://dc01.corp.local', 'dc=corp,dc=local')
    >>> conn.login('user', 'Password1', 'corp.local')
    >>> enum = ADCSEnumerator(conn, 'corp.local')
    >>> snapshot = enum.enumerate()
    >>> print(snapshot.summary())
    """

    # LDAP attributes to fetch for templates
    TEMPLATE_ATTRS = [
        "cn", "displayName", "distinguishedName",
        "msPKI-Cert-Template-OID",
        "msPKI-Template-Schema-Version",
        "msPKI-Template-Minor-Revision",
        "pKIExtendedKeyUsage",
        "msPKI-Enrollment-Flag",
        "msPKI-Certificate-Name-Flag",
        "msPKI-Private-Key-Flag",
        "msPKI-RA-Signature",
        "msPKI-Certificate-Policy",
        "msPKI-RA-Application-Policies",
        "pKIExpirationPeriod",
        "pKIOverlapPeriod",
        "nTSecurityDescriptor",
        "objectGUID",
        "whenCreated",
        "whenChanged",
    ]

    # LDAP attributes to fetch for CAs
    CA_ATTRS = [
        "cn", "displayName", "distinguishedName",
        "dNSHostName",
        "cACertificate",
        "certificateTemplates",
        "flags",
        "nTSecurityDescriptor",
        "objectGUID",
        "whenCreated",
        "whenChanged",
    ]

    def __init__(
        self,
        ldap_connection: LDAPConnection,
        domain: str,
        resolve_sids: bool = False,
    ):
        """
        Parameters
        ----------
        ldap_connection : impacket LDAPConnection (already authenticated)
        domain          : target domain FQDN (e.g. 'corp.local')
        resolve_sids    : attempt to resolve SID → sAMAccountName (slower)
        """
        self._conn = ldap_connection
        self._domain = domain
        self._resolve_sids = resolve_sids
        self._base_dn = self._domain_to_dn(domain)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enumerate(self) -> ADCSSnapshot:
        """
        Full enumeration: CAs + Templates + ACLs.
        Returns a populated ADCSSnapshot.
        """
        snapshot = ADCSSnapshot(domain=self._domain)
        errors = []

        logger.info("[*] Starting AD CS enumeration for domain: %s", self._domain)

        # 1. Enumerate Certificate Authorities
        try:
            cas = self.enumerate_cas()
            snapshot.certificate_authorities = cas
            logger.info("[+] Found %d Certificate Authority(ies)", len(cas))
        except Exception as exc:
            msg = f"CA enumeration failed: {exc}"
            logger.warning("[-] %s", msg)
            errors.append(msg)

        # 2. Enumerate Certificate Templates
        try:
            templates = self.enumerate_templates()
            snapshot.certificate_templates = templates
            logger.info("[+] Found %d Certificate Template(s)", len(templates))
        except Exception as exc:
            msg = f"Template enumeration failed: {exc}"
            logger.warning("[-] %s", msg)
            errors.append(msg)

        snapshot.errors = errors
        return snapshot

    def enumerate_cas(self) -> List[CertificateAuthority]:
        """
        Query pKIEnrollmentService objects from LDAP.
        Returns a list of CertificateAuthority objects.
        """
        base = f"{LDAP_ENROLLMENT_SERVICES},{self._base_dn}"
        search_filter = "(objectClass=pKIEnrollmentService)"

        results = self._ldap_search(base, search_filter, self.CA_ATTRS)
        cas = []
        for entry in results:
            ca = self._parse_ca_entry(entry)
            if ca:
                cas.append(ca)
        return cas

    def enumerate_templates(self) -> List[CertificateTemplate]:
        """
        Query pKICertificateTemplate objects from LDAP.
        Returns a list of CertificateTemplate objects.
        """
        base = f"{LDAP_TEMPLATES_CONTAINER},{self._base_dn}"
        search_filter = "(objectClass=pKICertificateTemplate)"

        results = self._ldap_search(base, search_filter, self.TEMPLATE_ATTRS)
        templates = []
        for entry in results:
            tmpl = self._parse_template_entry(entry)
            if tmpl:
                templates.append(tmpl)
        return templates

    def get_template_by_name(self, name: str) -> Optional[CertificateTemplate]:
        """Fetch a single template by its common name."""
        base = f"{LDAP_TEMPLATES_CONTAINER},{self._base_dn}"
        search_filter = f"(&(objectClass=pKICertificateTemplate)(cn={ldap.escape_filter_chars(name)}))"
        results = self._ldap_search(base, search_filter, self.TEMPLATE_ATTRS)
        if results:
            return self._parse_template_entry(results[0])
        return None

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------

    def _parse_ca_entry(self, entry) -> Optional[CertificateAuthority]:
        try:
            attrs = self._entry_to_dict(entry)
            ca = CertificateAuthority(
                name=self._get_str(attrs, "cn"),
                display_name=self._get_str(attrs, "displayName"),
                dns_name=self._get_str(attrs, "dNSHostName"),
                domain=self._domain,
            )

            # Parse CA certificate
            cert_bytes = self._get_bytes(attrs, "cACertificate")
            if cert_bytes:
                ca.ca_cert_raw = cert_bytes
                ca.ca_cert_thumbprint, ca.ca_cert_subject, ca.ca_cert_serial = \
                    self._parse_cert_basic(cert_bytes)

            # Templates published on this CA
            templates_raw = attrs.get("certificateTemplates", [])
            if isinstance(templates_raw, list):
                ca.enabled_templates = [
                    t.decode() if isinstance(t, bytes) else str(t)
                    for t in templates_raw
                ]
            elif templates_raw:
                v = templates_raw.decode() if isinstance(templates_raw, bytes) else str(templates_raw)
                ca.enabled_templates = [v]

            # flags / edit flags
            flags_val = self._get_int(attrs, "flags")
            ca.ca_flags = flags_val

            # nTSecurityDescriptor
            sd_bytes = self._get_bytes(attrs, "nTSecurityDescriptor")
            if sd_bytes:
                ca.security_descriptor = sd_bytes
                ca.acl_entries = self._parse_acl(sd_bytes)

            ca.raw = attrs
            return ca

        except Exception as exc:
            logger.debug("Failed to parse CA entry: %s", exc)
            return None

    def _parse_template_entry(self, entry) -> Optional[CertificateTemplate]:
        try:
            attrs = self._entry_to_dict(entry)
            tmpl = CertificateTemplate(
                name=self._get_str(attrs, "cn"),
                display_name=self._get_str(attrs, "displayName"),
                oid=self._get_str(attrs, "msPKI-Cert-Template-OID"),
                schema_version=self._get_int(attrs, "msPKI-Template-Schema-Version", default=1),
            )

            # EKUs — multi-valued attribute, each value is an OID string
            ekus_raw = attrs.get("pKIExtendedKeyUsage", [])
            if isinstance(ekus_raw, list):
                tmpl.ekus = [
                    e.decode() if isinstance(e, bytes) else str(e)
                    for e in ekus_raw
                ]
            elif ekus_raw:
                tmpl.ekus = [ekus_raw.decode() if isinstance(ekus_raw, bytes) else str(ekus_raw)]

            # Flags (integers stored as UTF-8 strings in LDAP)
            tmpl.enrollment_flags  = self._get_int(attrs, "msPKI-Enrollment-Flag")
            tmpl.name_flags        = self._get_int(attrs, "msPKI-Certificate-Name-Flag")
            tmpl.private_key_flags = self._get_int(attrs, "msPKI-Private-Key-Flag")
            tmpl.ra_signatures_required = self._get_int(attrs, "msPKI-RA-Signature")

            # Policies
            tmpl.cert_policies = self._get_list_str(attrs, "msPKI-Certificate-Policy")
            tmpl.ra_application_policies = self._get_list_str(attrs, "msPKI-RA-Application-Policies")

            # Validity periods (binary encoded FILETIME-derived period)
            tmpl.validity_period = self._get_bytes(attrs, "pKIExpirationPeriod")
            tmpl.renewal_period  = self._get_bytes(attrs, "pKIOverlapPeriod")

            # nTSecurityDescriptor
            sd_bytes = self._get_bytes(attrs, "nTSecurityDescriptor")
            if sd_bytes:
                tmpl.security_descriptor = sd_bytes
                tmpl.acl_entries = self._parse_acl(sd_bytes)

            tmpl.raw = attrs
            return tmpl

        except Exception as exc:
            logger.debug("Failed to parse template entry '%s': %s",
                         entry.get("cn", "UNKNOWN"), exc)
            return None

    # ------------------------------------------------------------------
    # ACL parsing
    # ------------------------------------------------------------------

    def _parse_acl(self, sd_bytes: bytes) -> List[ACEEntry]:
        """
        Parse a raw nTSecurityDescriptor into a list of ACEEntry objects.
        Uses impacket's SR_SECURITY_DESCRIPTOR / ldaptypes.
        """
        aces = []
        try:
            sd = SR_SECURITY_DESCRIPTOR()
            sd.fromString(sd_bytes)

            if sd["Dacl"] and sd["Dacl"] != b"":
                for ace in sd["Dacl"].aces:
                    try:
                        ace_type_id = ace["AceType"]
                        # 0x00 = ACCESS_ALLOWED_ACE_TYPE, 0x01 = ACCESS_DENIED_ACE_TYPE
                        # 0x05 = ACCESS_ALLOWED_OBJECT_ACE_TYPE
                        ace_type = "ALLOW" if ace_type_id in (0x00, 0x05) else "DENY"

                        mask = int(ace["Ace"]["Mask"]["Mask"])
                        sid  = ace["Ace"]["Sid"].formatCanonical()

                        object_type = ""
                        if ace_type_id == 0x05:  # Object ACE
                            try:
                                object_type = str(ace["Ace"]["ObjectType"])
                            except Exception:
                                pass

                        entry = ACEEntry(
                            sid=sid,
                            ace_type=ace_type,
                            rights=mask,
                            object_type=object_type,
                            is_inherited=bool(ace["AceFlags"] & 0x10),
                        )
                        aces.append(entry)
                    except Exception as inner:
                        logger.debug("ACE parse error: %s", inner)
        except Exception as exc:
            logger.debug("SD parse error: %s", exc)
        return aces

    # ------------------------------------------------------------------
    # LDAP helpers
    # ------------------------------------------------------------------

    def _ldap_search(self, base: str, search_filter: str, attributes: List[str]):
        """
        Execute a paged LDAP search and collect all entries.
        Uses SimplePagedResultsControl for large result sets.
        """
        results = []
        page_control = SimplePagedResultsControl(criticality=True, size=200)

        try:
            paged = self._conn.search(
                searchBase=base,
                searchFilter=search_filter,
                attributes=attributes,
                searchControls=[page_control],
            )
            if paged:
                for entry in paged:
                    if hasattr(entry, "entry_to_dict") or hasattr(entry, "__iter__"):
                        results.append(entry)
        except LDAPSearchError as exc:
            # Gracefully handle non-existent containers
            if "noSuchObject" in str(exc) or "32" in str(exc):
                logger.debug("LDAP base '%s' does not exist — skipping", base)
            else:
                raise

        return results

    @staticmethod
    def _entry_to_dict(entry) -> dict:
        """Convert an LDAP entry to a plain dict. Handles impacket entry types."""
        d = {}
        try:
            for attr in entry:
                key = str(attr)
                vals = entry[attr]
                if hasattr(vals, "__iter__") and not isinstance(vals, (str, bytes)):
                    vals_list = list(vals)
                    d[key] = vals_list[0] if len(vals_list) == 1 else vals_list
                else:
                    d[key] = vals
        except Exception:
            pass
        return d

    @staticmethod
    def _get_str(attrs: dict, key: str, default: str = "") -> str:
        val = attrs.get(key, default)
        if val is None:
            return default
        if isinstance(val, bytes):
            return val.decode(errors="replace")
        return str(val)

    @staticmethod
    def _get_int(attrs: dict, key: str, default: int = 0) -> int:
        val = attrs.get(key, default)
        if val is None:
            return default
        try:
            if isinstance(val, bytes):
                return int(val.decode(errors="replace"))
            return int(val)
        except (ValueError, TypeError):
            return default

    @staticmethod
    def _get_bytes(attrs: dict, key: str) -> Optional[bytes]:
        val = attrs.get(key)
        if val is None:
            return None
        if isinstance(val, bytes):
            return val
        if isinstance(val, str):
            return val.encode()
        return None

    @staticmethod
    def _get_list_str(attrs: dict, key: str) -> List[str]:
        val = attrs.get(key, [])
        if not val:
            return []
        if isinstance(val, list):
            return [v.decode() if isinstance(v, bytes) else str(v) for v in val]
        if isinstance(val, bytes):
            return [val.decode()]
        return [str(val)]

    @staticmethod
    def _domain_to_dn(domain: str) -> str:
        return ",".join(f"DC={part}" for part in domain.split("."))

    @staticmethod
    def _parse_cert_basic(cert_der: bytes) -> Tuple[str, str, str]:
        """
        Parse minimal fields from DER-encoded certificate.
        Returns (thumbprint_hex, subject_str, serial_hex).
        Uses cryptography library if available, else returns empty strings.
        """
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            import binascii

            cert = x509.load_der_x509_certificate(cert_der)
            thumbprint = binascii.hexlify(
                cert.fingerprint(hashes.SHA1())
            ).decode().upper()
            subject = cert.subject.rfc4514_string()
            serial  = format(cert.serial_number, "X")
            return thumbprint, subject, serial
        except Exception:
            return "", "", ""
