"""
Path Traversal & Local File Inclusion (LFI) Detection Plugin.
OWASP Top 10: A01:2021 - Broken Access Control / A03:2021 - Injection.
Detects directory traversal vulnerabilities via file parameter fuzzing.
"""

import re
from typing import List, Optional, Tuple
from .base import ActivePlugin, PluginContext, PluginResult, PluginCategory
from mwavs.core.engine import HTTPEngine
from mwavs.core.request_wrapper import RequestBuilder
from mwavs.core.utils import Finding
from mwavs.core.exceptions import RequestException


class PathTraversalPlugin(ActivePlugin):
    name = "lfi"
    description = "Path Traversal & Local File Inclusion (LFI) Detection"
    category = PluginCategory.INJECTION
    author = "CyberSecurity Research Team"
    version = "1.0.0"
    default_severity = "high"
    cvss_score = 7.5
    cwe_id = "CWE-22"
    references = [
        "https://owasp.org/www-community/attacks/Path_Traversal",
        "https://cwe.mitre.org/data/definitions/22.html",
        "https://portswigger.net/web-security/file-path-traversal"
    ]

    LFI_PAYLOADS = [
        # Linux standard
        "../../../../etc/passwd",
        "/etc/passwd",
        "....//....//....//....//etc/passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        # Windows standard
        "..\\..\\..\\..\\windows\\win.ini",
        "../../../../windows/win.ini",
        "C:\\windows\\win.ini",
        "C:/windows/win.ini",
    ]

    FILE_SIGNATURES = [
        (r"root:.*?:0:0:", "Linux /etc/passwd contents revealed"),
        (r"\[extensions\]|\[fonts\]|\[files\]", "Windows win.ini configuration revealed"),
        (r"daemon:.*?:[0-9]+:[0-9]+:", "Linux daemon user signature revealed"),
    ]

    SUSPICIOUS_PARAMS = {
        'file', 'page', 'path', 'include', 'doc', 'document', 'filename',
        'template', 'view', 'read', 'folder', 'layout', 'cat', 'load'
    }

    def run(self, engine: HTTPEngine, target: str, context: PluginContext) -> PluginResult:
        result = self.create_result()
        try:
            injection_points = self.get_injection_points(target, context)
            if not injection_points:
                return self.postprocess(result)

            for param_name, param_value, location in injection_points:
                if self.should_stop():
                    break
                for finding in self.test_parameter(engine, target, param_name, param_value, location, context):
                    result.add_finding(finding)
                    result.requests_made += 1
        except Exception as e:
            result.add_error(f"LFI scan failed: {str(e)}")
            self.logger.error(f"LFI error: {e}")

        return self.postprocess(result)

    def test_parameter(
        self,
        engine: HTTPEngine,
        target: str,
        param_name: str,
        param_value: str,
        location: str,
        context: PluginContext
    ) -> List[Finding]:
        """Test a parameter for path traversal / LFI."""
        findings = []
        for payload in self.LFI_PAYLOADS:
            if self.should_stop():
                break

            try:
                req = self._build_test_request(target, param_name, payload, location, context)
                resp = engine.request(req)

                matched_evidence = self._check_signatures(resp.text)
                if matched_evidence:
                    findings.append(self.create_finding(
                        vulnerability_type="Path Traversal / Local File Inclusion",
                        url=target,
                        severity="high",
                        confidence=95.0,
                        parameter=param_name,
                        payload=payload,
                        evidence=matched_evidence,
                        description=(
                            f"Path Traversal vulnerability detected in parameter '{param_name}'. "
                            f"Injected traversal payload '{payload}' revealed sensitive system file content."
                        ),
                        remediation=(
                            "Validate user input before processing. Use an allowlist of permitted file names, "
                            "avoid passing file paths directly from user input, or use path canonicalization "
                            "and verify that the resolved path stays within the base directory."
                        ),
                        response_data={'status_code': resp.status_code, 'evidence': matched_evidence[:200]}
                    ))
                    break
            except RequestException:
                continue
        return findings

    def _check_signatures(self, response_text: str) -> Optional[str]:
        for pattern, desc in self.FILE_SIGNATURES:
            m = re.search(pattern, response_text, re.IGNORECASE)
            if m:
                return f"{desc}: '{m.group(0)}'"
        return None

    def _build_test_request(self, target, param_name, payload, location, context):
        if location == 'url':
            params = dict(context.parameters)
            params[param_name] = payload
            return RequestBuilder(target).params(params).headers(context.headers).cookies(context.cookies).build()
        else:
            body = dict(context.body_params)
            body[param_name] = payload
            return RequestBuilder(target).post().data(body).headers(context.headers).cookies(context.cookies).build()
