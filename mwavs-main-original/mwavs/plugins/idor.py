"""
Insecure Direct Object Reference (IDOR) & Broken Object Level Authorization Plugin.
OWASP Top 10: A01:2021 - Broken Access Control.
Tests numeric and predictable identifiers for improper access control boundaries.
"""

from typing import List, Optional
from .base import ActivePlugin, PluginContext, PluginResult, PluginCategory
from mwavs.core.engine import HTTPEngine
from mwavs.core.request_wrapper import RequestBuilder
from mwavs.core.utils import Finding
from mwavs.core.exceptions import RequestException


class IDORPlugin(ActivePlugin):
    name = "idor"
    description = "Insecure Direct Object Reference (IDOR) Detection"
    category = PluginCategory.AUTHORIZATION
    author = "CyberSecurity Research Team"
    version = "1.0.0"
    default_severity = "high"
    cvss_score = 7.1
    cwe_id = "CWE-639"
    references = [
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
        "https://cwe.mitre.org/data/definitions/639.html"
    ]

    ID_PARAMS = {
        'id', 'user_id', 'userid', 'account_id', 'account', 'uid', 'doc_id',
        'order_id', 'invoice', 'profile_id', 'item_id', 'report_id', 'file_id'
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

                # Target identifier parameters or integers
                is_candidate = (param_name.lower() in self.ID_PARAMS) or (str(param_value).isdigit())
                if not is_candidate:
                    continue

                # Generate altered probe ID (increment, decrement, zero, boundary test)
                test_values = []
                if str(param_value).isdigit():
                    val = int(param_value)
                    test_values = [str(val + 1), str(max(0, val - 1)), "0", "1"]
                else:
                    test_values = ["1", "2", "admin", "100"]

                baseline_req = self._build_request(target, param_name, param_value, location, context)
                try:
                    baseline_resp = engine.request(baseline_req)
                    result.requests_made += 1
                except RequestException:
                    continue

                for alt_val in test_values:
                    if alt_val == str(param_value):
                        continue

                    try:
                        probe_req = self._build_request(target, param_name, alt_val, location, context)
                        probe_resp = engine.request(probe_req)
                        result.requests_made += 1

                        # Potential IDOR indicator: HTTP 200, substantial content, and different response content
                        if probe_resp.status_code == 200 and probe_resp.content_length > 150:
                            if abs(probe_resp.content_length - baseline_resp.content_length) > 20:
                                finding = self.create_finding(
                                    vulnerability_type="Potential IDOR (Insecure Direct Object Reference)",
                                    url=target,
                                    severity="high",
                                    confidence=80.0,
                                    parameter=param_name,
                                    payload=alt_val,
                                    evidence=(
                                        f"Altering parameter '{param_name}' from '{param_value}' to '{alt_val}' "
                                        f"returned HTTP 200 with content length {probe_resp.content_length} bytes."
                                    ),
                                    description=(
                                        f"Possible Broken Object Level Authorization on parameter '{param_name}'. "
                                        "The application allows navigating record identifiers without verifying user ownership."
                                    ),
                                    remediation=(
                                        "Implement strict server-side access control checks before accessing objects. "
                                        "Verify that the authenticated user has explicit permission to view or manipulate the requested record."
                                    ),
                                    response_data={'original_id': param_value, 'altered_id': alt_val, 'status_code': 200}
                                )
                                result.add_finding(finding)
                                break
                    except RequestException:
                        continue
        except Exception as e:
            result.add_error(f"IDOR scan failed: {str(e)}")
            self.logger.error(f"IDOR error: {e}")

        return self.postprocess(result)

    def _build_request(self, target, param_name, value, location, context):
        if location == 'url':
            params = dict(context.parameters)
            params[param_name] = value
            return RequestBuilder(target).params(params).headers(context.headers).cookies(context.cookies).build()
        else:
            body = dict(context.body_params)
            body[param_name] = value
            return RequestBuilder(target).post().data(body).headers(context.headers).cookies(context.cookies).build()
