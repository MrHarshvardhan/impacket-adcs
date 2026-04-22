# setup.py
from setuptools import setup, find_packages
import os

# Read long description from README.md
here = os.path.abspath(os.path.dirname(__file__))
with open(os.path.join(here, "README.md"), encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="impacket-adcs",
    version="0.1.0",
    description=(
        "Active Directory Certificate Services (AD CS) enumeration, "
        "vulnerability analysis, and certificate request module for Impacket"
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="MrHarshvardhan",
    author_email="buddy4130@gmail.com",
    url="https://github.com/MrHarshvardhan/impacket-adcs",
    license="Apache Software License 2.0",
    packages=find_packages(exclude=["tests*", "examples*"]),
    include_package_data=True,
    python_requires=">=3.8",
    install_requires=[
        "impacket>=0.11.0",
        "cryptography>=3.4",
        "pyasn1>=0.4",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov",
            "build",
            "twine",
        ],
    },
    entry_points={
        "console_scripts": [
            "adcs-enum=impacket_adcs.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Science/Research",
        "License :: OSI Approved :: Apache Software License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Networking",
    ],
    keywords=[
        "impacket", "active-directory", "adcs", "certificates",
        "penetration-testing", "red-team", "esc1", "esc6",
        "pki", "kerberos", "ldap", "security-research",
    ],
)
