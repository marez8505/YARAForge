"""
setup.py — YARAForge package installation configuration.
"""

from setuptools import setup, find_packages
import os

# Read long description from README
here = os.path.abspath(os.path.dirname(__file__))
with open(os.path.join(here, "README.md"), encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="yaraforge",
    version="1.0.0",
    author="Edward Marez",
    author_email="marez8505@github",
    description="Custom YARA Rule Collection and File Scanner for Malware Detection",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/marez8505/YARAForge",
    packages=find_packages(),
    package_data={
        "yaraforge": [
            "rules/**/*.yar",
            "rules/**/*.yara",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Science/Research",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=[
        "jinja2>=3.0.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov>=4.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "yaraforge=yaraforge.main:main",
        ],
    },
    keywords=[
        "yara", "malware", "security", "forensics", "detection",
        "threat-intelligence", "ioc", "incident-response",
    ],
    project_urls={
        "Bug Reports": "https://github.com/marez8505/YARAForge/issues",
        "Source": "https://github.com/marez8505/YARAForge",
    },
)
