# impacket_adcs/constants.py
#
# Impacket-style AD CS (Active Directory Certificate Services) Module
#
# Based on:
#   - [MS-WCCE]: Windows Client Certificate Enrollment Protocol
#   - [MS-ICPR]: ICertPassage Remote Protocol
#   - [MS-ADTS]: Active Directory Technical Specification
#   - RFC 5280: Internet X.509 PKI Certificate and CRL Profile
#
# References:
#   - SpecterOps "Certified Pre-Owned" whitepaper (2021)
#   - ESC1–ESC13 vulnerability classes
#
# Author:  Research / Community Contribution
# License: Apache 2.0 (matching Impacket)
#
# IMPORTANT: This module is intended for use in authorized penetration
# testing, red team engagements, and security research ONLY.
# Unauthorized use against systems you do not own or have explicit
# written permission to test is illegal and unethical.

# ---------------------------------------------------------------------------
# Extended Key Usage (EKU) OIDs relevant to AD CS abuse
# ---------------------------------------------------------------------------

EKU_ANY_PURPOSE               = "2.5.29.37.0"
EKU_CLIENT_AUTH               = "1.3.6.1.5.5.7.3.2"
EKU_SERVER_AUTH               = "1.3.6.1.5.5.7.3.1"
EKU_SMART_CARD_LOGON          = "1.3.6.1.4.1.311.20.2.2"
EKU_PKINIT_CLIENT_AUTH        = "1.3.6.1.5.2.3.4"
EKU_CERTIFICATE_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
EKU_CODE_SIGNING              = "1.3.6.1.5.5.7.3.3"
EKU_OCSP_SIGNING              = "1.3.6.1.5.5.7.3.9"
EKU_TIMESTAMP_SIGNING         = "1.3.6.1.5.5.7.3.8"

EKU_NAMES = {
    EKU_ANY_PURPOSE:               "Any Purpose",
    EKU_CLIENT_AUTH:               "Client Authentication",
    EKU_SERVER_AUTH:               "Server Authentication",
    EKU_SMART_CARD_LOGON:          "Smart Card Logon",
    EKU_PKINIT_CLIENT_AUTH:        "PKINIT Client Auth",
    EKU_CERTIFICATE_REQUEST_AGENT: "Certificate Request Agent",
    EKU_CODE_SIGNING:              "Code Signing",
    EKU_OCSP_SIGNING:              "OCSP Signing",
    EKU_TIMESTAMP_SIGNING:         "Timestamp Signing",
}

# EKUs that allow authentication — used for ESC1/ESC3 detection
AUTHENTICATION_EKUS = {
    EKU_ANY_PURPOSE,
    EKU_CLIENT_AUTH,
    EKU_SMART_CARD_LOGON,
    EKU_PKINIT_CLIENT_AUTH,
}

# ---------------------------------------------------------------------------
# Certificate Template msPKI-Certificate-Name-Flag bitmask
# MS-CRTD section 2.28
# ---------------------------------------------------------------------------

CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT               = 0x00000001
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME      = 0x00010000
CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS          = 0x00400000
CT_FLAG_SUBJECT_ALT_REQUIRE_SPN                 = 0x00800000
CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID      = 0x01000000
CT_FLAG_SUBJECT_ALT_REQUIRE_UPN                 = 0x02000000
CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL               = 0x04000000
CT_FLAG_SUBJECT_ALT_REQUIRE_DNS                 = 0x08000000
CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN               = 0x10000000
CT_FLAG_SUBJECT_REQUIRE_EMAIL                   = 0x20000000
CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME             = 0x40000000
CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH          = 0x80000000

# ---------------------------------------------------------------------------
# Certificate Template msPKI-Enrollment-Flag bitmask
# MS-CRTD section 2.27
# ---------------------------------------------------------------------------

CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS            = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS                       = 0x00000002
CT_FLAG_PUBLISH_TO_KRA_CONTAINER               = 0x00000004
CT_FLAG_PUBLISH_TO_DS                          = 0x00000008
CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERT     = 0x00000010
CT_FLAG_AUTO_ENROLLMENT                        = 0x00000020
CT_FLAG_CT_FLAG_DOMAIN_AUTHENTICATION_NOT_REQUIRED = 0x00000080
CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT   = 0x00000040
CT_FLAG_USER_INTERACTION_REQUIRED              = 0x00000100
CT_FLAG_ADD_TEMPLATE_NAME                      = 0x00000200
CT_FLAG_ADD_EMAIL                              = 0x00000400
CT_FLAG_PUBLISH_TO_KRA_CONTAINER2              = 0x00000800
CT_FLAG_IS_CA_TEMPLATE                         = 0x00001000
CT_FLAG_ADD_OCSP_NOCHECK                       = 0x00002000
CT_FLAG_ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL = 0x00004000
CT_FLAG_NOREVOCATIONINFOINISSUEDCERTS          = 0x00008000
CT_FLAG_INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS = 0x00010000
CT_FLAG_ALLOW_ENROLL_ON_BEHALF_OF              = 0x00020000
CT_FLAG_ADD_OCSP_NOCHECK2                      = 0x00040000
CT_FLAG_ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL2 = 0x00080000
CT_FLAG_NO_SECURITY_EXTENSION                  = 0x00100000

# ---------------------------------------------------------------------------
# msPKI-Private-Key-Flag bitmask
# ---------------------------------------------------------------------------

CT_FLAG_REQUIRE_PRIVATE_KEY_ARCHIVAL           = 0x00000001
CT_FLAG_EXPORTABLE_KEY                         = 0x00000010
CT_FLAG_STRONG_KEY_PROTECTION_REQUIRED         = 0x00000020
CT_FLAG_REQUIRE_ALTERNATE_SIGNATURE_ALGORITHM  = 0x00000040
CT_FLAG_REQUIRE_SAME_KEY_RENEWAL               = 0x00000080
CT_FLAG_USE_LEGACY_PROVIDER                    = 0x00000100
CT_FLAG_ATTEST_NONE                            = 0x00000000
CT_FLAG_ATTEST_REQUIRED                        = 0x00002000
CT_FLAG_ATTEST_PREFERRED                       = 0x00001000
CT_FLAG_SERVER_VERSION_2                       = 0x00400000

# ---------------------------------------------------------------------------
# Certificate Authority flags (from pKIExpirationPeriod / flags attr)
# ---------------------------------------------------------------------------

CA_FLAG_NO_TEMPLATE_SUPPORT                    = 0x00000001
CA_FLAG_SUPPORTS_NT_AUTHENTICATION             = 0x00000004
CA_FLAG_CA_SERVERTYPE_ADVANCED                 = 0x00000008

# ---------------------------------------------------------------------------
# LDAP attribute names for AD CS objects
# ---------------------------------------------------------------------------

LDAP_ATTR_TEMPLATE_NAME          = "cn"
LDAP_ATTR_DISPLAY_NAME           = "displayName"
LDAP_ATTR_OBJECT_CLASS           = "objectClass"
LDAP_ATTR_PKI_EKU                = "pKIExtendedKeyUsage"
LDAP_ATTR_PKI_DEFAULT_KEY_SPEC   = "pKIDefaultKeySpec"
LDAP_ATTR_PKI_MAX_ISSUING_DEPTH  = "pKIMaxIssuingDepth"
LDAP_ATTR_ENROLLMENT_FLAGS       = "msPKI-Enrollment-Flag"
LDAP_ATTR_NAME_FLAGS             = "msPKI-Certificate-Name-Flag"
LDAP_ATTR_PRIVATE_KEY_FLAGS      = "msPKI-Private-Key-Flag"
LDAP_ATTR_RA_SIGNATURE           = "msPKI-RA-Signature"
LDAP_ATTR_SCHEMA_VERSION         = "msPKI-Template-Schema-Version"
LDAP_ATTR_MINOR_REVISION         = "msPKI-Template-Minor-Revision"
LDAP_ATTR_CERT_POLICY            = "msPKI-Certificate-Policy"
LDAP_ATTR_RA_APPLICATION_POLICIES = "msPKI-RA-Application-Policies"
LDAP_ATTR_NT_SECURITY_DESCRIPTOR = "nTSecurityDescriptor"
LDAP_ATTR_OBJECT_GUID            = "objectGUID"
LDAP_ATTR_WHEN_CREATED           = "whenCreated"
LDAP_ATTR_WHEN_CHANGED           = "whenChanged"
LDAP_ATTR_PKI_EXPIRATION_PERIOD  = "pKIExpirationPeriod"
LDAP_ATTR_PKI_OVERLAP_PERIOD     = "pKIOverlapPeriod"
LDAP_ATTR_DNS_HOST_NAME          = "dNSHostName"
LDAP_ATTR_CA_CERT                = "cACertificate"
LDAP_ATTR_CERT_TEMPLATES         = "certificateTemplates"

# ---------------------------------------------------------------------------
# LDAP base paths for PKI objects
# ---------------------------------------------------------------------------

LDAP_PKI_CONTAINER              = "CN=Public Key Services,CN=Services,CN=Configuration"
LDAP_CA_CONTAINER               = "CN=Certification Authorities," + LDAP_PKI_CONTAINER
LDAP_TEMPLATES_CONTAINER        = "CN=Certificate Templates," + LDAP_PKI_CONTAINER
LDAP_NTAuth_CONTAINER           = "CN=NTAuthCertificates," + LDAP_PKI_CONTAINER
LDAP_ENROLLMENT_SERVICES        = "CN=Enrollment Services," + LDAP_PKI_CONTAINER
LDAP_OID_CONTAINER              = "CN=OID," + LDAP_PKI_CONTAINER

# ---------------------------------------------------------------------------
# Well-known Active Directory Rights GUIDs
# (used in ACL analysis for ESC4/ESC5/ESC7)
# ---------------------------------------------------------------------------

RIGHT_DS_CONTROL_ACCESS         = "00000000-0000-0000-0000-000000000000"
RIGHT_CERTIFICATE_ENROLLMENT    = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
RIGHT_CERTIFICATE_AUTOENROLLMENT = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
RIGHT_DS_WRITE_PROPERTY         = "00000000-0000-0000-0000-000000000000"

# Generic rights bitmask
ADS_RIGHT_DS_WRITE_PROP         = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS     = 0x00000100
ADS_RIGHT_WRITE_DAC             = 0x00040000
ADS_RIGHT_WRITE_OWNER           = 0x00080000
ADS_RIGHT_GENERIC_ALL           = 0x10000000
ADS_RIGHT_GENERIC_WRITE         = 0x40000000

# ---------------------------------------------------------------------------
# ESC vulnerability class identifiers
# ---------------------------------------------------------------------------

class ESCVulnClass:
    ESC1  = "ESC1"   # Enrollee supplies SAN + auth EKU + low enroll rights
    ESC2  = "ESC2"   # Any Purpose EKU or no EKU
    ESC3  = "ESC3"   # Enrollment Agent template misuse
    ESC4  = "ESC4"   # Vulnerable template ACL (write permissions)
    ESC5  = "ESC5"   # Vulnerable PKI object ACL
    ESC6  = "ESC6"   # CA allows SAN in request (EDITF_ATTRIBUTESUBJECTALTNAME2)
    ESC7  = "ESC7"   # CA ACL misconfiguration
    ESC8  = "ESC8"   # NTLM relay to HTTP AD CS endpoint
    ESC9  = "ESC9"   # No security extension on certificate
    ESC11 = "ESC11"  # IF_ENFORCEENCRYPTICERTREQUEST not set

# ---------------------------------------------------------------------------
# ICPR RPC protocol specifics (MS-ICPR)
# ---------------------------------------------------------------------------

CR_IN_ENCRYPTEDKEYBLOB          = 0x00000200
CR_IN_FORMATANY                 = 0x00000000
CR_IN_PKCS10                    = 0x00000100
CR_IN_KEYGEN                    = 0x00000200
CR_IN_PKCS7                     = 0x00000300
CR_IN_FULLRESPONSE              = 0x00040000
CR_IN_MACHINE                   = 0x00100000
CR_IN_ROBO                      = 0x00200000
CR_IN_CLIENTIDNONE              = 0x00100000
CR_IN_CHALLENGERESPONSE         = 0x00010000

CR_DISP_INCOMPLETE              = 0x00000000
CR_DISP_ERROR                   = 0x00000001
CR_DISP_DENIED                  = 0x00000002
CR_DISP_ISSUED                  = 0x00000003
CR_DISP_ISSUED_OUT_OF_BAND      = 0x00000004
CR_DISP_UNDER_SUBMISSION        = 0x00000005
CR_DISP_REVOKED                 = 0x00000006

CR_DISP_NAMES = {
    CR_DISP_INCOMPLETE:         "Incomplete",
    CR_DISP_ERROR:              "Error",
    CR_DISP_DENIED:             "Denied",
    CR_DISP_ISSUED:             "Issued",
    CR_DISP_ISSUED_OUT_OF_BAND: "Issued (out of band)",
    CR_DISP_UNDER_SUBMISSION:   "Pending (under submission)",
    CR_DISP_REVOKED:            "Revoked",
}

EDITF_ATTRIBUTESUBJECTALTNAME2  = 0x00040000  # CA-level flag for ESC6
