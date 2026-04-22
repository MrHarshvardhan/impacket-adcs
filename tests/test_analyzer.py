# tests/test_analyzer.py
#
# Unit tests for ADCSAnalyzer vulnerability detection logic.
# No live AD connection required — operates on synthetic structures.
#
# Run: python -m pytest tests/ -v

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from impacket_adcs.analyzer import ADCSAnalyzer
from impacket_adcs.constants import (
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME,
    CT_FLAG_PEND_ALL_REQUESTS,
    CT_FLAG_NO_SECURITY_EXTENSION,
    EKU_CLIENT_AUTH,
    EKU_ANY_PURPOSE,
    EKU_CERTIFICATE_REQUEST_AGENT,
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_GENERIC_ALL,
    ADS_RIGHT_WRITE_DAC,
    ESCVulnClass,
)
from impacket_adcs.structures import (
    CertificateTemplate,
    CertificateAuthority,
    ACEEntry,
    ADCSSnapshot,
)


# -----------------------------------------------------------------------
# Test fixtures
# -----------------------------------------------------------------------

def make_template(
    name="TestTemplate",
    ekus=None,
    name_flags=0,
    enrollment_flags=0,
    private_key_flags=0,
    ra_signatures=0,
    acl_entries=None,
) -> CertificateTemplate:
    """Factory for CertificateTemplate with sane defaults."""
    return CertificateTemplate(
        name=name,
        display_name=name,
        ekus=ekus if ekus is not None else [EKU_CLIENT_AUTH],
        name_flags=name_flags,
        enrollment_flags=enrollment_flags,
        private_key_flags=private_key_flags,
        ra_signatures_required=ra_signatures,
        acl_entries=acl_entries or [],
    )


def make_ca(
    name="TestCA",
    dns_name="dc01.corp.local",
    edit_flags=0,
    user_specified_san=False,
    acl_entries=None,
    web_endpoints=None,
    # Pass web_endpoints=["http://..."] explicitly to trigger ESC8
) -> CertificateAuthority:
    """Factory for CertificateAuthority with sane defaults."""
    return CertificateAuthority(
        name=name,
        dns_name=dns_name,
        edit_flags=edit_flags,
        user_specified_san=user_specified_san,
        acl_entries=acl_entries or [],
        web_endpoints=web_endpoints or [],
    )


def low_priv_enroll_ace() -> ACEEntry:
    """ACE granting Authenticated Users the control access right (Enroll)."""
    return ACEEntry(
        sid="S-1-5-11",  # Authenticated Users
        ace_type="ALLOW",
        rights=ADS_RIGHT_DS_CONTROL_ACCESS,
    )


def low_priv_write_ace() -> ACEEntry:
    """ACE granting Everyone write permission on a template/CA."""
    return ACEEntry(
        sid="S-1-1-0",  # Everyone
        ace_type="ALLOW",
        rights=ADS_RIGHT_WRITE_DAC,
    )


@pytest.fixture
def analyzer():
    return ADCSAnalyzer()


# -----------------------------------------------------------------------
# ESC1 tests
# -----------------------------------------------------------------------

class TestESC1:
    def test_detects_esc1_classic(self, analyzer):
        """Classic ESC1: enrollee supplies SAN + auth EKU + no approval + low-priv enroll."""
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enrollment_flags=0,
            ra_signatures=0,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC1
        assert findings[0].severity == "CRITICAL"
        assert ESCVulnClass.ESC1 in tmpl.vulnerabilities

    def test_esc1_not_detected_when_approval_required(self, analyzer):
        """ESC1 should NOT fire when manager approval is required."""
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enrollment_flags=CT_FLAG_PEND_ALL_REQUESTS,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 0

    def test_esc1_not_detected_when_ra_required(self, analyzer):
        """ESC1 should NOT fire when RA signature is required."""
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            ra_signatures=1,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 0

    def test_esc1_not_detected_without_low_priv_enroll(self, analyzer):
        """ESC1 should NOT fire if no low-priv principal has enrollment rights."""
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            acl_entries=[],  # No ACEs at all
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 0

    def test_esc1_alt_san_flag(self, analyzer):
        """ESC1 should also fire on CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME."""
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 1

    def test_esc1_no_eku_treated_as_auth(self, analyzer):
        """No EKU = unrestricted = treated as authentication-capable."""
        tmpl = make_template(
            ekus=[],
            name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc1(tmpl)
        assert len(findings) == 1


# -----------------------------------------------------------------------
# ESC2 tests
# -----------------------------------------------------------------------

class TestESC2:
    def test_detects_any_purpose_eku(self, analyzer):
        tmpl = make_template(
            ekus=[EKU_ANY_PURPOSE],
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc2(tmpl)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC2
        assert findings[0].severity == "HIGH"

    def test_detects_no_eku(self, analyzer):
        tmpl = make_template(
            ekus=[],
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc2(tmpl)
        assert len(findings) == 1

    def test_not_detected_when_approval_required(self, analyzer):
        tmpl = make_template(
            ekus=[EKU_ANY_PURPOSE],
            enrollment_flags=CT_FLAG_PEND_ALL_REQUESTS,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc2(tmpl)
        assert len(findings) == 0

    def test_not_detected_with_specific_eku(self, analyzer):
        tmpl = make_template(
            ekus=[EKU_CLIENT_AUTH],
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc2(tmpl)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# ESC3 tests
# -----------------------------------------------------------------------

class TestESC3:
    def test_detects_agent_template(self, analyzer):
        tmpl = make_template(
            ekus=[EKU_CERTIFICATE_REQUEST_AGENT],
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc3(tmpl)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC3

    def test_not_detected_with_ra_required(self, analyzer):
        tmpl = make_template(
            ekus=[EKU_CERTIFICATE_REQUEST_AGENT],
            ra_signatures=1,
            acl_entries=[low_priv_enroll_ace()],
        )
        findings = analyzer.check_esc3(tmpl)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# ESC4 tests
# -----------------------------------------------------------------------

class TestESC4:
    def test_detects_write_dac_by_everyone(self, analyzer):
        tmpl = make_template(
            acl_entries=[low_priv_write_ace()],
        )
        findings = analyzer.check_esc4(tmpl)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC4

    def test_not_detected_with_no_dangerous_aces(self, analyzer):
        tmpl = make_template(acl_entries=[])
        findings = analyzer.check_esc4(tmpl)
        assert len(findings) == 0

    def test_deny_ace_not_flagged(self, analyzer):
        deny_ace = ACEEntry(
            sid="S-1-1-0",
            ace_type="DENY",  # Deny ACE should NOT be flagged
            rights=ADS_RIGHT_WRITE_DAC,
        )
        tmpl = make_template(acl_entries=[deny_ace])
        findings = analyzer.check_esc4(tmpl)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# ESC6 tests
# -----------------------------------------------------------------------

class TestESC6:
    def test_detects_edit_flags_set(self, analyzer):
        ca = make_ca(edit_flags=EDITF_ATTRIBUTESUBJECTALTNAME2)
        findings = analyzer.check_esc6(ca)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC6
        assert findings[0].severity == "CRITICAL"

    def test_detects_user_specified_san_flag(self, analyzer):
        ca = make_ca(user_specified_san=True)
        findings = analyzer.check_esc6(ca)
        assert len(findings) == 1

    def test_not_detected_without_flag(self, analyzer):
        ca = make_ca(edit_flags=0, user_specified_san=False)
        findings = analyzer.check_esc6(ca)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# ESC8 tests
# -----------------------------------------------------------------------

class TestESC8:
    def test_detects_http_web_endpoint(self, analyzer):
        ca = make_ca(web_endpoints=["http://dc01.corp.local/certsrv/"])
        findings = analyzer.check_esc8(ca)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC8
        assert findings[0].severity == "HIGH"

    def test_not_detected_without_http_endpoint(self, analyzer):
        ca = make_ca(web_endpoints=[])
        findings = analyzer.check_esc8(ca)
        assert len(findings) == 0

    def test_not_detected_with_https_only(self, analyzer):
        ca = make_ca(web_endpoints=["https://dc01.corp.local/certsrv/"])
        findings = analyzer.check_esc8(ca)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# ESC9 tests
# -----------------------------------------------------------------------

class TestESC9:
    def test_detects_no_security_extension(self, analyzer):
        tmpl = make_template(
            enrollment_flags=CT_FLAG_NO_SECURITY_EXTENSION,
        )
        findings = analyzer.check_esc9(tmpl)
        assert len(findings) == 1
        assert findings[0].vuln_class == ESCVulnClass.ESC9
        assert findings[0].severity == "MEDIUM"

    def test_not_detected_without_flag(self, analyzer):
        tmpl = make_template(enrollment_flags=0)
        findings = analyzer.check_esc9(tmpl)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# Full snapshot analysis
# -----------------------------------------------------------------------

class TestFullAnalysis:
    def test_analyze_snapshot_populates_findings(self, analyzer):
        """End-to-end test: analyze() populates snapshot.findings."""
        snapshot = ADCSSnapshot(domain="corp.local")
        snapshot.certificate_templates = [
            make_template(
                name="VulnTemplate",
                ekus=[EKU_CLIENT_AUTH],
                name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
                acl_entries=[low_priv_enroll_ace()],
            ),
            make_template(
                name="SafeTemplate",
                ekus=[EKU_CLIENT_AUTH],
                name_flags=0,
                acl_entries=[],
            ),
        ]
        snapshot.certificate_authorities = [
            # VulnCA: ESC6 only — no HTTP endpoint, so no ESC8
            make_ca("VulnCA", edit_flags=EDITF_ATTRIBUTESUBJECTALTNAME2, web_endpoints=[]),
            make_ca("SafeCA", web_endpoints=[]),
        ]

        findings = analyzer.analyze(snapshot)

        assert len(findings) >= 2  # At least ESC1 + ESC6
        assert len(snapshot.vulnerable_templates) == 1
        assert len(snapshot.vulnerable_cas) == 1
        assert snapshot.vulnerable_templates[0].name == "VulnTemplate"
        assert snapshot.vulnerable_cas[0].name == "VulnCA"

    def test_no_false_positives_on_clean_env(self, analyzer):
        """Clean environment should produce zero findings."""
        snapshot = ADCSSnapshot(domain="corp.local")
        snapshot.certificate_templates = [
            make_template(
                name="CleanTemplate",
                ekus=[EKU_CLIENT_AUTH],
                name_flags=0,
                enrollment_flags=CT_FLAG_PEND_ALL_REQUESTS,
                ra_signatures=1,
                acl_entries=[],
            ),
        ]
        snapshot.certificate_authorities = [
            # No HTTP endpoints, no dangerous flags → zero findings
            make_ca("CleanCA", edit_flags=0, user_specified_san=False, web_endpoints=[]),
        ]

        findings = analyzer.analyze(snapshot)
        assert len(findings) == 0


# -----------------------------------------------------------------------
# Reporter tests
# -----------------------------------------------------------------------

class TestReporter:
    def test_text_report_contains_domain(self):
        from impacket_adcs.reporter import ADCSReporter
        snap = ADCSSnapshot(domain="testdomain.local")
        reporter = ADCSReporter(snap)
        report = reporter.to_text()
        assert "testdomain.local" in report

    def test_json_report_is_valid(self):
        import json
        from impacket_adcs.reporter import ADCSReporter
        snap = ADCSSnapshot(domain="testdomain.local")
        reporter = ADCSReporter(snap)
        report_json = reporter.to_json()
        parsed = json.loads(report_json)
        assert parsed["metadata"]["domain"] == "testdomain.local"
        assert "findings" in parsed
        assert "certificate_authorities" in parsed

    def test_markdown_report_has_summary_table(self):
        from impacket_adcs.reporter import ADCSReporter
        snap = ADCSSnapshot(domain="testdomain.local")
        reporter = ADCSReporter(snap)
        report_md = reporter.to_markdown()
        assert "## Summary" in report_md
        assert "|" in report_md  # has table


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
