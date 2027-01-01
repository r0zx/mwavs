"""
Interactive Demo Menu for MWAVS (Modular Web Application Vulnerability Scanner)
Designed for final semester project examination and live demonstration.
"""

import os
import sys
import subprocess
import time
import webbrowser

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
MWAVS_DIR = os.path.join(ROOT_DIR, "mwavs-main-original")
PYTHON_EXE = sys.executable

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def set_terminal_utf8():
    if os.name == 'nt':
        os.system('chcp 65001 > nul')

def run_command(cmd, desc=""):
    clear_screen()
    print("=" * 65)
    print(f" DEMONSTRATION: {desc}")
    print("=" * 65)
    print(f"Executing: {' '.join(cmd)}\n")
    
    env = os.environ.copy()
    env["PYTHONPATH"] = MWAVS_DIR
    env["PYTHONIOENCODING"] = "utf-8"
    
    start = time.time()
    try:
        subprocess.run(cmd, env=env, check=False)
    except Exception as e:
        print(f"[!] Error: {e}")
    elapsed = time.time() - start
    
    print("\n" + "=" * 65)
    print(f" Execution completed in {elapsed:.2f} seconds.")
    print("=" * 65)
    input("\nPress Enter to return to main menu...")

def open_report(filename):
    path = os.path.join(ROOT_DIR, filename)
    if os.path.exists(path):
        print(f"[*] Opening {filename} in your default browser...")
        webbrowser.open(f"file:///{os.path.abspath(path)}")
        time.sleep(1)
    else:
        print(f"[!] Report {filename} does not exist yet. Run the scan first!")
        input("\nPress Enter to continue...")

def main():
    set_terminal_utf8()
    
    while True:
        clear_screen()
        print("+" + "-" * 63 + "+")
        print("|        MWAVS - FINAL PROJECT EXAM DEMO CONTROLLER             |")
        print("|     Modular Web Application Vulnerability Scanner             |")
        print("+" + "-" * 63 + "+")
        print("|  [LOCAL TARGET - Guaranteed Offline Demo at http://127.0.0.1:8888] |")
        print("|   1. Scan SQL Injection (Generates 'sqli_demo_report.html')   |")
        print("|   2. Scan Cross-Site Scripting (XSS)                          |")
        print("|   3. Scan Open Redirect                                       |")
        print("|                                                               |")
        print("|  [PUBLIC TARGET - Live Web Testing: demo.testfire.net]         |")
        print("|   4. Scan Live XSS (Generates 'live_xss_report.html')          |")
        print("|   5. Scan Live Directory & Sensitive Path Enumeration         |")
        print("|                                                               |")
        print("|  [REPORTS & DOCUMENTATION]                                    |")
        print("|   6. Open SQLi HTML Report in Browser                         |")
        print("|   7. Open Live XSS HTML Report in Browser                     |")
        print("|   8. Check Scanner Plugins & Version Details                  |")
        print("|                                                               |")
        print("|   0. Exit                                                     |")
        print("+" + "-" * 63 + "+")
        
        choice = input("Enter option [0-8]: ").strip()
        
        if choice == '1':
            cmd = [
                PYTHON_EXE, "-m", "mwavs.cli.main",
                "--url", "http://127.0.0.1:8888/sqli?id=1",
                "--scan", "sqli",
                "--output", "html",
                "--output-file", "sqli_demo_report.html"
            ]
            run_command(cmd, "Detecting SQL Injection on Local Testbed")
            
        elif choice == '2':
            cmd = [
                PYTHON_EXE, "-m", "mwavs.cli.main",
                "--url", "http://127.0.0.1:8888/xss?query=test",
                "--scan", "xss"
            ]
            run_command(cmd, "Detecting Reflected XSS on Local Testbed")
            
        elif choice == '3':
            cmd = [
                PYTHON_EXE, "-m", "mwavs.cli.main",
                "--url", "http://127.0.0.1:8888/redirect?url=test",
                "--scan", "openredirect"
            ]
            run_command(cmd, "Detecting Open Redirect on Local Testbed")
            
        elif choice == '4':
            cmd = [
                PYTHON_EXE, "-m", "mwavs.cli.main",
                "--url", "http://demo.testfire.net/search.jsp?query=test",
                "--scan", "xss",
                "--output", "html",
                "--output-file", "live_xss_report.html"
            ]
            run_command(cmd, "Live Reflected XSS Scan on demo.testfire.net")
            
        elif choice == '5':
            cmd = [
                PYTHON_EXE, "-m", "mwavs.cli.main",
                "--url", "http://demo.testfire.net/index.jsp?content=personal.htm",
                "--scan", "dir"
            ]
            run_command(cmd, "Live Directory Enumeration on demo.testfire.net")
            
        elif choice == '6':
            open_report("sqli_demo_report.html")
            
        elif choice == '7':
            open_report("live_xss_report.html")
            
        elif choice == '8':
            cmd = [PYTHON_EXE, "-m", "mwavs.cli.main", "--list-plugins"]
            run_command(cmd, "Listing Available Scanner Plugins")
            
        elif choice == '0':
            print("\nExiting. Good luck with your project review!")
            break
        else:
            print("\n[!] Invalid option. Please choose between 0 and 8.")
            time.sleep(1)

if __name__ == "__main__":
    main()
