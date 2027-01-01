from .base import BasePlugin, PluginContext, PluginResult, PluginCategory
"""
JavaScript-based XSS Detection Plugin.
Uses Playwright to render pages and detect DOM-based XSS in the rendered DOM.
"""

import sys
from typing import List, Optional
from mwavs.core.engine import HTTPEngine
from mwavs.core.response_wrapper import ResponseWrapper
from mwavs.core.utils import Finding
from mwavs.plugins.xss import XSSPlugin
from mwavs.core.logger import get_logger

logger = get_logger("js_xss")

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    logger.warning("Playwright not installed. JavaScript rendering XSS plugin will not be available.")


class JSRenderXSSPlugin(BasePlugin):
    """
    JavaScript rendering based XSS detection plugin.
    
    Features:
    - Renders pages with JavaScript enabled using Playwright
    - Extracts rendered HTML and checks for DOM-based XSS hints
    - Can be used to detect XSS that only appears after JavaScript execution
    """
    
    name = "js_xss"
    description = "JavaScript rendering based XSS detection module"
    category = PluginCategory.XSS
    author = "Security Team"
    version = "1.0.0"
    default_severity = "high"
    
    references = [
        "https://owasp.org/www-community/attacks/xss/",
        "https://cwe.mitre.org/data/definitions/79.html",
        "https://portswigger.net/web-security/cross-site-scripting",
    ]
    
    # Timeout for page rendering (in seconds)
    render_timeout = 30
    # Wait for network idle after page load
    wait_for_network_idle = True
    
    def __init__(self, config=None):
        super().__init__(config)
        if not PLAYWRIGHT_AVAILABLE:
            self.logger.error("Playwright is not installed. JS Render XSS plugin will not function.")
        self.xss_plugin = XSSPlugin(config)
    
    def _render_page(self, url: str) -> Optional[str]:
        """
        Render the page using Playwright and return the rendered HTML.
        """
        if not PLAYWRIGHT_AVAILABLE:
            return None
            
        try:
            with sync_playwright() as p:
                # Launch browser
                browser = p.chromium.launch(headless=True, args=['--no-sandbox'])
                page = browser.new_page()
                
                # Set timeout
                page.set_default_timeout(self.render_timeout * 1000)
                
                # Go to URL
                if self.wait_for_network_idle:
                    page.goto(url, wait_until="networkidle")
                else:
                    page.goto(url, wait_until="load")
                
                # Get rendered HTML
                html_content = page.content()
                
                # Close browser
                browser.close()
                
                return html_content
        except Exception as e:
            self.logger.error(f"Failed to render page {url}: {e}")
            return None
    
    def run(
        self,
        engine: HTTPEngine,
        target: str,
        context: PluginContext
    ) -> PluginResult:
        """Execute JavaScript rendering based XSS scanning."""
        result = self.create_result()
        
        if not PLAYWRIGHT_AVAILABLE:
            result.add_error("Playwright is not installed. JavaScript rendering XSS plugin is not available.")
            return self.postprocess(result)
        
        try:
            # Render the page
            html_content = self._render_page(target)
            
            if not html_content:
                result.add_error("Failed to render target page")
                return self.postprocess(result)
            
            # Create a mock response wrapper with the rendered HTML
            mock_response = ResponseWrapper(
                status_code=200,
                headers={'content-type': 'text/html'},
                body=html_content.encode('utf-8'),
                url=target,
                elapsed_time=0.0,
                request_fingerprint="js_rendered",
            )
            
            # Use the existing XSS plugin's DOM-based XSS check on the rendered HTML
            dom_findings = self.xss_plugin._check_dom_xss_patterns(target, mock_response)
            
            for finding in dom_findings:
                # Adjust the finding to indicate it's from JavaScript rendering
                finding.vulnerability_type = "DOM-based XSS (via JavaScript rendering)"
                finding.description = (
                    f"DOM-based XSS detected via JavaScript rendering. "
                    f"{finding.description}"
                )
                result.add_finding(finding)
                
        except Exception as e:
            result.add_error(f"JavaScript rendering XSS error: {str(e)}")
            self.logger.error(f"Error during JavaScript rendering XSS scan: {e}", exc_info=True)
        
        return self.postprocess(result)
