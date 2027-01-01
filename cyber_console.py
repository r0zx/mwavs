"""
Interactive Cyber Security CLI Console for MWAVS
Organized presentation runner with comprehensive OWASP Top 10 coverage.
"""

import os
import sys
import subprocess
import time
import webbrowser
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt
from rich.text import Text

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
MWAVS_DIR = ROOT_DIR
REPORTS_DIR = os.path.join(ROOT_DIR, "reports")
DEMO_DIR = os.path.join(ROOT_DIR, "demo_environment")
PYTHON_EXE = sys.executable

os.makedirs(REPORTS_DIR, exist_ok=True)
console = Console()

def run_scanner_command(cmd, title, target_url, scan_type, output_file=None):
    console.clear()
    
    table = Table(show_header=False, box=None)
    table.add_row("[bold cyan]Target URL:[/bold cyan]", f"[yellow]{target_url}[/yellow]")
    table.add_row("[bold cyan]OWASP Module:[/bold cyan]", f"[magenta]{scan_type}[/magenta]")
    table.add_row("[bold cyan]Report Output:[/bold cyan]", f"[green]{output_file if output_file else 'Terminal Display'}[/green]")
    table.add_row("[bold cyan]Traffic Pacing:[/bold cyan]", "[green]Adaptive rate pacing + Browser User-Agent[/green]")
    
    panel = Panel(
        table,
        title=f"[bold green]MWAVS SEC-OPS ENGINE: {title}[/bold green]",
        border_style="bright_blue"
    )
    console.print(panel)
    console.print("\n[dim]Initializing request wrappers and executing security checks...[/dim]\n")
    
    env = os.environ.copy()
    env["PYTHONPATH"] = MWAVS_DIR
    env["PYTHONIOENCODING"] = "utf-8"
    
    start = time.time()
    try:
        subprocess.run(cmd, env=env, check=False)
    except Exception as e:
        console.print(f"[bold red][!] Execution failed: {e}[/bold red]")
    
    elapsed = time.time() - start
    console.print(f"\n[bold green][+] Audit session concluded in {elapsed:.2f} seconds.[/bold green]")
    Prompt.ask("\n[bold yellow]Press Enter to return to Cyber Console[/bold yellow]")

def open_report(filename):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        path = os.path.join(ROOT_DIR, filename)
    
    if os.path.exists(path):
        console.print(f"[bold green][*] Opening interactive report: {os.path.basename(path)}[/bold green]")
        webbrowser.open(f"file:///{os.path.abspath(path)}")
        time.sleep(1)
    else:
        console.print(f"[bold red][!] Report '{filename}' not found. Run the scan first.[/bold red]")
        Prompt.ask("[yellow]Press Enter to continue[/yellow]")

def list_all_reports():
    console.clear()
    console.print(Panel("[bold cyan]STORED SECURITY AUDIT REPORTS[/bold cyan]", border_style="cyan"))
    
    files = [f for f in os.listdir(REPORTS_DIR) if f.endswith(".html")]
    if not files:
        console.print("[yellow]No reports stored yet in reports/ directory.[/yellow]")
    else:
        table = Table(title="Generated Vulnerability & Posture Reports", border_style="green")
        table.add_column("No.", justify="center", style="bold green", width=6)
        table.add_column("Report Filename", style="bold white", width=35)
        table.add_column("File Size (KB)", justify="right", style="cyan", width=15)
        
        for idx, f in enumerate(files, 1):
            fpath = os.path.join(REPORTS_DIR, f)
            size = os.path.getsize(fpath) / 1024
            table.add_row(str(idx), f, f"{size:.1f} KB")
        console.print(table)
        
        sel = Prompt.ask("\nEnter report number to launch in browser (or 0 to cancel)", default="0")
        if sel.isdigit() and 1 <= int(sel) <= len(files):
            open_report(files[int(sel)-1])
            return

    Prompt.ask("\n[bold yellow]Press Enter to return[/bold yellow]")

def start_local_server_prompt():
    server_script = os.path.join(DEMO_DIR, "vulnerable_demo_server.py")
    if os.name == "nt":
        subprocess.Popen([PYTHON_EXE, server_script, "8888"], creationflags=subprocess.CREATE_NEW_CONSOLE)
    else:
        subprocess.Popen([PYTHON_EXE, server_script, "8888"], start_new_session=True)
    console.print("[bold green][+] Testbed web server launched on http://127.0.0.1:8888/[/bold green]")
    time.sleep(1.5)

def main():
    while True:
        console.clear()
        
        banner_text = Text()
        banner_text.append("MWAVS: Modular Web Application Vulnerability Scanner\n", style="bold red")
        banner_text.append("Comprehensive OWASP Top 10 Security Auditing Framework", style="dim white")
        console.print(Panel(banner_text, border_style="red", expand=False))
        
        menu_table = Table(title="[bold yellow]OWASP TOP 10 AUDITING MATRIX[/bold yellow]", border_style="cyan")
        menu_table.add_column("Key", style="bold green", justify="center", width=5)
        menu_table.add_column("OWASP Category", style="magenta", width=22)
        menu_table.add_column("Vulnerability Module", style="bold white", width=30)
        menu_table.add_column("Default Scope", style="cyan", width=20)

        menu_table.add_row("1", "A05: Security Misconfig", "OWASP Security Headers Audit", "Live Target")
        menu_table.add_row("2", "A03: Injection", "Cross-Site Scripting (XSS)", "Live Target")
        menu_table.add_row("3", "A01: Broken Access", "Directory & Path Discovery", "Live Target")
        menu_table.add_row("4", "A03: Injection", "SQL Injection (DBMS Fingerprint)", "Local Controlled")
        menu_table.add_row("5", "A01: Broken Access", "Path Traversal / LFI (CWE-22)", "Local / Live Target")
        menu_table.add_row("6", "A01: Broken Access", "Insecure Direct Object Ref (IDOR)", "Local / Live Target")
        menu_table.add_row("7", "A01: Broken Access", "Open Redirect (CWE-601)", "Local Controlled")
        menu_table.add_row("8", "A10: SSRF", "Server-Side Request Forgery", "Local / Live Target")
        menu_table.add_row("9", "Environment", "Start / Restart Local Testbed", "Port :8888")
        menu_table.add_row("R", "Reporting", "Browse & Open Stored HTML Reports", "HTML Viewer")
        menu_table.add_row("P", "Architecture", "Inspect Registered Plugins (10 Total)", "Plugin System")
        menu_table.add_row("0", "Exit", "Exit Framework Console", "Terminal")

        console.print(menu_table)
        
        choice = Prompt.ask("\n[bold cyan]Select OWASP Security Operation[/bold cyan]", choices=["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "R", "r", "P", "p"], default="1")
        choice = choice.upper()
        
        if choice == "1":
            target = Prompt.ask("Enter URL for Security Headers Audit", default="http://demo.testfire.net")
            out = os.path.join("reports", "live_headers_report.html")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "headers", "--output", "html", "--output-file", out]
            run_scanner_command(cmd, "Security Headers Audit", target, "headers", out)
            
        elif choice == "2":
            target = Prompt.ask("Enter target with query parameter", default="http://demo.testfire.net/search.jsp?query=test")
            out = os.path.join("reports", "live_xss_report.html")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "xss", "--output", "html", "--output-file", out, "--delay", "0.2"]
            run_scanner_command(cmd, "Context-Aware Reflected XSS", target, "xss", out)
            
        elif choice == "3":
            target = Prompt.ask("Enter root URL for path enumeration", default="http://demo.testfire.net/index.jsp?content=personal.htm")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "dir", "--delay", "0.1"]
            run_scanner_command(cmd, "Directory & Sensitive Endpoint Enumeration", target, "dir")
            
        elif choice == "4":
            target = "http://127.0.0.1:8888/sqli?id=1"
            out = os.path.join("reports", "demo_sqli_report.html")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "sqli", "--output", "html", "--output-file", out]
            run_scanner_command(cmd, "Error-Based SQL Injection", target, "sqli", out)
            
        elif choice == "5":
            target = Prompt.ask("Enter target with file/page parameter", default="http://127.0.0.1:8888/index.html?file=test")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "lfi"]
            run_scanner_command(cmd, "Path Traversal & Local File Inclusion", target, "lfi")

        elif choice == "6":
            target = Prompt.ask("Enter target with object/account parameter", default="http://127.0.0.1:8888/sqli?id=1")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "idor"]
            run_scanner_command(cmd, "Insecure Direct Object Reference (IDOR)", target, "idor")
            
        elif choice == "7":
            target = "http://127.0.0.1:8888/redirect?url=test"
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "openredirect"]
            run_scanner_command(cmd, "Open Redirect Parameter Analysis", target, "openredirect")

        elif choice == "8":
            target = Prompt.ask("Enter target with url/endpoint parameter", default="http://127.0.0.1:8888/redirect?url=http://127.0.0.1:8888")
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--url", target, "--scan", "ssrf"]
            run_scanner_command(cmd, "Server-Side Request Forgery Probing", target, "ssrf")
            
        elif choice == "9":
            start_local_server_prompt()
            
        elif choice == "R":
            list_all_reports()
            
        elif choice == "P":
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--list-plugins"]
            run_scanner_command(cmd, "Architecture & Plugin Registry", "Framework Engine", "introspection")
            
        elif choice == "0":
            console.print("[bold red]Terminating Cyber Security Console. Session closed.[/bold red]")
            break

if __name__ == "__main__":
    main()
