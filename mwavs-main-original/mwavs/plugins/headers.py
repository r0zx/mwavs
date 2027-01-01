"""
Security Headers & Defensive Posture Analysis Plugin.
Audits target web application against OWASP Secure Headers Project standards:
  - Content-Security-Policy (CSP)
  - Strict-Transport-Security (HSTS)
  - X-Frame-Options (Clickjacking defense)
  - X-Content-Type-Options (MIME sniffing)
  - Referrer-Policy
  - Permissions-Policy
  - Server header information leaks
"""

from typing import List, Dict, Any, Optional
from .base import BasePlugin, PluginContext, PluginResult, PluginCategory
from mwavs.core.engine import HTTPEngine
from mwavs.core.request_wrapper import RequestBuilder
from mwavs.core.utils import Finding


class SecurityHeadersPlugin(BasePlugin):
    name = "headers"
    description = "OWASP Defensive Security Headers & Server Disclosure Audit"
    category = PluginCategory.CONFIGURATION
    author = "CyberSecurity Research Team"
    version = "1.1.0"
    default_severity = "low"
    cwe_id = "CWE-693"
    references = [
        "https://owasp.org/www-project-secure-headers/",
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/693.html"
    ]

    SECURITY_HEADERS = {
        'Content-Security-Policy': {
            'severity': 'medium',
            'desc': 'Protects against Cross-Site Scripting (XSS) and data injection by specifying trusted sources.',
            'remediation': 'Configure a strong Content-Security-Policy header restricting script-src, object-src, and default-src.'
        },
        'Strict-Transport-Security': {
            'severity': 'medium',
            'desc': 'Enforces HTTPS communication and prevents SSL-stripping man-in-the-middle attacks.',
            'remediation': 'Set Strict-Transport-Security with max-age >= 31536000 and includeSubDomains.'
        },
        'X-Frame-Options': {
            'severity': 'low',
            'desc': 'Mitigates Clickjacking by controlling whether the site can be embedded in iframes.',
            'remediation': 'Set X-Frame-Options to DENY or SAMEORIGIN.'
        },
        'X-Content-Type-Options': {
            'severity': 'low',
            'desc': 'Prevents MIME-type confusion attacks and executable content sniffing.',
            'remediation': 'Set X-Content-Type-Options: nosniff.'
        },
        'Referrer-Policy': {
            'severity': 'low',
            'desc': 'Controls how much referrer information is leaked to third-party endpoints.',
            'remediation': 'Set Referrer-Policy: strict-origin-when-cross-origin.'
        },
        'Permissions-Policy': {
            'severity': 'info',
            'desc': 'Restricts browser device features (camera, microphone, geolocation).',
            'remediation': 'Declare explicit Permissions-Policy directives for browser features.'
        }
    }

    def run(self, engine: HTTPEngine, target: str, context: PluginContext) -> PluginResult:
        result = self.create_result()
        try:
            req = RequestBuilder(target).headers(context.headers).cookies(context.cookies).build()
            response = engine.request(req)
            result.requests_made += 1

            headers_lower = {k.lower(): (k, v) for k, v in response.headers.items()}

            # 1. Check for missing defense-in-depth security headers
            for header, info in self.SECURITY_HEADERS.items():
                if header.lower() not in headers_lower:
                    finding = self.create_finding(
                        vulnerability_type=f"Missing Security Header: {header}",
                        url=target,
                        severity=info['severity'],
                        confidence=100.0,
                        evidence=f"Header '{header}' was not found in server response headers.",
                        description=f"Defense-in-depth risk: {info['desc']}",
                        remediation=info['remediation'],
                        response_data={'status_code': response.status_code, 'headers_checked': list(response.headers.keys())}
                    )
                    result.add_finding(finding)

            # 2. Check for Information Disclosure in Server & X-Powered-By headers
            for leak_header in ['Server', 'X-Powered-By', 'X-AspNet-Version']:
                if leak_header.lower() in headers_lower:
                    orig_name, val = headers_lower[leak_header.lower()]
                    finding = self.create_finding(
                        vulnerability_type=f"Server Fingerprint Leak: {orig_name}",
                        url=target,
                        severity="low",
                        confidence=95.0,
                        evidence=f"{orig_name}: {val}",
                        description=f"The web application discloses server architecture details via the '{orig_name}' header ({val}). This aids attackers in targeted exploit selection.",
                        remediation=f"Mask or suppress the '{orig_name}' header in the web server or reverse proxy configuration.",
                        response_data={'revealed_value': val}
                    )
                    result.add_finding(finding)

        except Exception as e:
            result.add_error(f"Security headers audit failed: {str(e)}")
            self.logger.error(f"Error auditing headers: {e}")

        return self.postprocess(result)
