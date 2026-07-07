import os
from unittest.mock import patch

from aws_vul_scanner.config import Settings


class TestSettings:
    def test_defaults(self):
        s = Settings()
        assert s.mode == "single"
        assert s.org_role_name == "OrganizationAccountAccessRole"
        assert s.max_concurrent_bedrock == 10
        assert s.log_level == "INFO"

    def test_standards_list(self):
        s = Settings(standards="cis,nist,owasp")
        assert s.standards_list == ["cis", "nist", "owasp"]

    def test_standards_list_with_spaces(self):
        s = Settings(standards=" cis , nist , owasp ")
        assert s.standards_list == ["cis", "nist", "owasp"]

    def test_env_override(self):
        with patch.dict(os.environ, {"SCANNER_MODE": "organization", "SCANNER_LOG_LEVEL": "DEBUG"}):
            s = Settings()
            assert s.mode == "organization"
            assert s.log_level == "DEBUG"

    def test_empty_standards(self):
        s = Settings(standards="")
        assert s.standards_list == []
