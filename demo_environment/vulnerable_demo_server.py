"""
Local Vulnerable Test Server for MWAVS Project Demo
Provides intentional vulnerability endpoints:
  - /xss?query=<script>alert(1)</script>
  - /sqli?id=1' OR '1'='1
  - /cors
  - /redirect?url=http://evil.com
  - /admin /backup /secret (Directory Enumeration)
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
import sys

class VulnerableHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Quiet standard HTTP access logs
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        # 1. Directory enumeration endpoints
        if parsed.path in ['/admin', '/admin/', '/backup', '/backup.zip', '/secret', '/login']:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(f"<h1>Admin & Sensitive Directory: {parsed.path}</h1>".encode('utf-8'))
            return

        # 2. XSS Endpoint
        if parsed.path == '/xss':
            query = params.get('query', ['guest'])[0]
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            # Vulnerable reflection in HTML body
            html_body = f"""<!DOCTYPE html>
<html>
<head><title>Search Results</title></head>
<body>
    <h1>Search Portal</h1>
    <p>Search results for: {query}</p>
</body>
</html>"""
            self.wfile.write(html_body.encode('utf-8'))
            return

        # 3. SQL Injection Endpoint
        if parsed.path == '/sqli':
            val = params.get('id', ['1'])[0]
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            # Trigger realistic SQL errors when quote or injection syntax appears
            if "'" in val or '"' in val:
                error_body = f"""<html>
<body>
    <h3>Database Query Execution Failed</h3>
    <p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '{val}' at line 1</p>
</body>
</html>"""
                self.wfile.write(error_body.encode('utf-8'))
            else:
                self.wfile.write(b"<html><body><h1>User Record 1: Alice (Admin)</h1></body></html>")
            return

        # 4. Open Redirect Endpoint
        if parsed.path == '/redirect':
            target_url = params.get('url', ['/'])[0]
            self.send_response(302)
            self.send_header('Location', target_url)
            self.end_headers()
            return

        # 5. Path Traversal / LFI Endpoint (simulated signatures)
        if parsed.path == '/lfi':
            file_param = params.get('file', ['welcome.txt'])[0]
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.end_headers()
            lower_file = file_param.lower()
            if 'etc/passwd' in lower_file:
                self.wfile.write(b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            elif 'win.ini' in lower_file:
                self.wfile.write(b"[fonts]\n[extensions]\n[files]\n")
            else:
                self.wfile.write(f"Showing file: {file_param}\n".encode('utf-8'))
            return

        # 6. IDOR Endpoint
        if parsed.path == '/idor':
            obj_id = params.get('id', ['1'])[0]
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            if obj_id == '1':
                body = (
                    "<html><body><h1>User Profile</h1>"
                    "<p>ID: 1 | User: alice | Role: standard | Email: alice@example.local | "
                    "Department: Engineering | Status: active</p></body></html>"
                )
            else:
                body = (
                    f"<html><body><h1>User Profile</h1>"
                    f"<p>ID: {obj_id} | User: bob_admin | Role: administrator | Email: bob@example.local | "
                    f"Department: Security Operations | API Token: demo-secret-token-998877665544332211 | "
                    f"Notes: Internal privileged account record</p></body></html>"
                )
            self.wfile.write(body.encode('utf-8'))
            return

        # 7. Permissive CORS Endpoint
        if parsed.path == '/cors':
            origin = self.headers.get('Origin', '*')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Access-Control-Allow-Credentials', 'true')
            self.end_headers()
            self.wfile.write(b'{"user": "alice", "role": "admin"}')
            return

        # 5. Default Home Page
        if parsed.path == '/' or parsed.path == '/index.html':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            home_html = """<!DOCTYPE html>
<html>
<head><title>MWAVS Demonstration Target Web App</title></head>
<body>
    <h2>MWAVS Testbed Application</h2>
    <ul>
        <li><a href="/xss?query=test">XSS Demo: /xss?query=test</a></li>
        <li><a href="/sqli?id=1">SQLi Demo: /sqli?id=1</a></li>
        <li><a href="/redirect?url=http://evil.com">Redirect Demo: /redirect?url=...</a></li>
        <li><a href="/admin">Protected Directory: /admin</a></li>
    </ul>
</body>
</html>"""
            self.wfile.write(home_html.encode('utf-8'))
            return

        # 404 for unknown endpoints
        self.send_response(404)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(b"<html><body><h1>404 Not Found</h1></body></html>")

def run(port=8888):
    server_address = ('127.0.0.1', port)
    httpd = HTTPServer(server_address, VulnerableHandler)
    print(f"[*] Vulnerable Test Server running at http://127.0.0.1:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server stopped.")

if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8888
    run(port)
