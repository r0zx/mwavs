@echo off
set PYTHONPATH=%~dp0mwavs-main-original
python -m mwavs.cli.main %*
