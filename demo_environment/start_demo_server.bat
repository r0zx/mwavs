@echo off
echo [*] Starting Local Vulnerable Demo Server on port 8888...
start "MWAVS Vulnerable Testbed Server" python vulnerable_demo_server.py 8888
echo [*] Server started in a separate window at http://127.0.0.1:8888/
