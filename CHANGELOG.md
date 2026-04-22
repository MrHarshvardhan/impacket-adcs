# Changelog

All notable changes to `impacket-adcs` will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [0.1.0] — 2024-xx-xx — Initial Release

### Added
- `ADCSEnumerator` — LDAP-based enumeration of certificate authorities
  and certificate templates (`pKIEnrollmentService`, `pKICertificateTemplate`)
- `ADCSAnalyzer` — vulnerability detection for ESC1, ESC2, ESC3, ESC4,
  ESC6, ESC7, ESC8, ESC9 vulnerability classes
- `CertificateRequester` — CSR generation and submission via MS-ICPR RPC
  and HTTP Web Enrollment (certsrv)
- `ADCSReporter` — text, Markdown, and JSON report output
- `adcs-enum` CLI tool with Impacket-style argument format
- 28 offline unit tests (pytest, no AD required)

### Known Limitations
- ESC3 CMC wrapping (PKCS#7 SignedData) is a stub — on-behalf-of
  enrollment not fully functional yet
- ESC5, ESC10, ESC11, ESC13 not yet implemented
- ESC8 detection requires web endpoints to be explicitly populated
  (auto-discovery via HTTP probe pending)

---

## [Unreleased]

### Planned
- Full CMC wrapping for ESC3
- ESC5, ESC10, ESC11, ESC13 detection
- HTTP probe for automatic certsrv endpoint discovery (ESC8)
- SID-to-sAMAccountName resolution in ACL output
- LDAPS support
