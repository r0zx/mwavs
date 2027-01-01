#!/usr/bin/env python3
"""Setup script for MWAVS."""

from setuptools import setup, find_packages
from pathlib import Path

readme_path = Path(__file__).parent / "README.md"
long_description = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""

setup(
    name="mwavs",
    version="1.0.0",
    author="r0zx",
    author_email="dhimanyatin4@gmail.com",
    description="Modular Web Application Vulnerability Scanner",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/r0zx/mwavs",
    packages=find_packages(exclude=["tests", "tests.*"]),
    include_package_data=True,
    package_data={
        "mwavs": [
            "data/payloads/*.txt",
            "data/wordlists/*.txt",
        ],
    },
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.31.0",
        "urllib3>=2.0.0",
        "beautifulsoup4>=4.12.0",
        "lxml>=4.9.0",
        "pyyaml>=6.0.1",
        "rich>=13.0.0",
        "aiohttp>=3.9.0",
    ],
    extras_require={
        "browser": [
            "playwright>=1.40.0",
        ],
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
            "pytest-asyncio>=0.21.0",
            "responses>=0.24.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "mwavs=mwavs.cli.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
    ],
    keywords="security, vulnerability, scanner, web, penetration-testing, xss, sqli",
)
