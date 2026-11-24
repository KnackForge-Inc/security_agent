"""Generate synthetic Black Duck, Prisma Cloud and Coverity sample reports.

    uv run python generate_sample_reports.py [output_dir]

All data is SYNTHETIC test data for the PSS Security Agents (Scan flow, Match, Triage).
CVE IDs are real, well-known CVEs so CISA KEV / NVD lookups behave realistically, but
scores, dates and descriptions are illustrative: never use these files as vulnerability truth.
BDSA IDs are made up. Column layouts are modelled on the tools' exports; verify them against
a real export from your own Black Duck, Prisma and Coverity before finalising parsers.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# One promoted build, shared by every report
# ---------------------------------------------------------------------------
PRODUCT = "OpIntel"
COMPONENT = "opintel-api"
VERSION = "4.2.0"
COMMIT = "9f3c2a7e5b1d4c8a6e0f2b3d4c5a6b7c8d9e0f1a"
BUILD_ID = "opintel-api-qa-20261123.4"
IMAGE = f"artifactory.orbit.example/opintel/{COMPONENT}:{VERSION}"
IMAGE_DIGEST = "sha256:" + hashlib.sha256(f"{COMPONENT}:{VERSION}".encode()).hexdigest()
SCAN_TIME = datetime(2026, 11, 23, 18, 42, 7, tzinfo=timezone.utc)
ISO = SCAN_TIME.strftime("%Y-%m-%dT%H:%M:%SZ")

# ---------------------------------------------------------------------------
# Application libraries (Maven). direct=True -> declared in pom.xml
# ---------------------------------------------------------------------------
LIBS = [
    # group, artifact, version, license, direct, match type, parent artifact
    ("org.springframework.boot", "spring-boot-starter-web", "2.6.5", "Apache-2.0", True, "Direct Dependency", None),
    ("org.springframework", "spring-webmvc", "5.3.17", "Apache-2.0", False, "Transitive Dependency", "spring-boot-starter-web"),
    ("org.springframework", "spring-beans", "5.3.17", "Apache-2.0", False, "Transitive Dependency", "spring-webmvc"),
    ("org.springframework", "spring-core", "5.3.17", "Apache-2.0", False, "Transitive Dependency", "spring-beans"),
    ("org.apache.tomcat.embed", "tomcat-embed-core", "9.0.60", "Apache-2.0", False, "Transitive Dependency", "spring-boot-starter-web"),
    ("com.fasterxml.jackson.core", "jackson-databind", "2.13.2", "Apache-2.0", False, "Transitive Dependency", "spring-boot-starter-web"),
    ("com.fasterxml.jackson.core", "jackson-core", "2.13.2", "Apache-2.0", False, "Transitive Dependency", "jackson-databind"),
    ("org.apache.logging.log4j", "log4j-core", "2.14.1", "Apache-2.0", True, "Direct Dependency", None),
    ("org.apache.logging.log4j", "log4j-api", "2.14.1", "Apache-2.0", False, "Transitive Dependency", "log4j-core"),
    ("org.apache.commons", "commons-text", "1.9", "Apache-2.0", True, "Direct Dependency", None),
    ("org.apache.commons", "commons-lang3", "3.12.0", "Apache-2.0", False, "Transitive Dependency", "commons-text"),
    ("commons-io", "commons-io", "2.11.0", "Apache-2.0", True, "Direct Dependency", None),
    ("io.netty", "netty-codec-http2", "4.1.94.Final", "Apache-2.0", True, "Direct Dependency", None),
    ("io.netty", "netty-handler", "4.1.94.Final", "Apache-2.0", False, "Transitive Dependency", "netty-codec-http2"),
    ("org.yaml", "snakeyaml", "1.30", "Apache-2.0", False, "Transitive Dependency", "spring-boot-starter-web"),
    ("com.google.guava", "guava", "31.0.1-jre", "Apache-2.0", True, "Direct Dependency", None),
    ("org.postgresql", "postgresql", "42.3.3", "BSD-2-Clause", True, "Direct Dependency", None),
    ("org.hibernate", "hibernate-core", "5.6.7.Final", "LGPL-2.1-only", True, "Direct Dependency", None),
    ("org.slf4j", "slf4j-api", "1.7.36", "MIT", False, "Transitive Dependency", "spring-boot-starter-web"),
    ("org.projectlombok", "lombok", "1.18.22", "MIT", True, "Direct Dependency", None),
    # vendored copy found by file match, not declared: tests match-type handling
    ("org.bouncycastle", "bcprov-jdk15on", "1.68", "MIT", False, "Files Exact", None),
]

# ---------------------------------------------------------------------------
# Vulnerabilities on application libraries (Black Duck security report)
# ---------------------------------------------------------------------------
# artifact, vuln id, related vuln id, source, base score, vector, cwe, published, fixed in, kev, solution, exploit, summary
BD_VULNS = [
    ("log4j-core", "CVE-2021-44228", "BDSA-2021-9101", "NVD", 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-502;CWE-917", "2021-12-10", "2.15.0", True, True, True,
     "JNDI lookups in log messages can load remote code when an attacker controls logged input."),
    ("log4j-core", "CVE-2021-45046", "", "NVD", 9.0, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-917", "2021-12-14", "2.16.0", True, True, True,
     "Incomplete fix for an earlier JNDI issue allows lookups through crafted context patterns."),
    ("spring-beans", "CVE-2022-22965", "BDSA-2022-9102", "NVD", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-94", "2022-04-01", "5.3.18", True, True, True,
     "Data binding on JDK 9+ can be abused to reach class loader properties and achieve remote code execution."),
    ("commons-text", "CVE-2022-42889", "", "NVD", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-94", "2022-10-13", "1.10.0", False, True, True,
     "Default string interpolation lookups can execute code or contact remote servers with untrusted input."),
    ("jackson-databind", "CVE-2022-42003", "", "NVD", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-502", "2022-10-02", "2.13.4.2", False, True, False,
     "Deeply nested wrapper arrays can exhaust resources when a specific deserialization feature is enabled."),
    ("jackson-databind", "CVE-2020-36518", "", "NVD", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-787", "2022-03-11", "2.13.2.1", False, True, False,
     "Deeply nested JSON objects can cause a stack overflow during deserialization."),
    ("netty-codec-http2", "CVE-2023-44487", "", "NVD", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "CWE-400", "2023-10-10", "4.1.100.Final", True, True, True,
     "Rapid stream reset in HTTP/2 lets a client consume server resources and deny service."),
    ("snakeyaml", "CVE-2022-1471", "BDSA-2022-9103", "NVD", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-502", "2022-12-01", "2.0", False, True, True,
     "The default constructor can instantiate arbitrary types from untrusted YAML."),
    ("guava", "CVE-2023-2976", "", "NVD", 7.1, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "CWE-552", "2023-06-14", "32.0.0-jre", False, True, False,
     "Temporary files may be created in a shared directory with permissions readable by other local users."),
    ("postgresql", "CVE-2022-31197", "", "NVD", 8.0, "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H", "CWE-89", "2022-08-03", "42.3.7", False, True, False,
     "Column names are not escaped in a result-set refresh path, allowing SQL injection in some schemas."),
    # BDSA-only advisory, no CVE and no score yet: tests the "unscored -> provisional P3" rule
    ("bcprov-jdk15on", "BDSA-2026-9104", "", "BDSA", None, "", "CWE-208", "2026-11-20", "", False, False, False,
     "Timing difference in a signature verification routine may leak information (no CVSS score assigned yet)."),
]

# ---------------------------------------------------------------------------
# Container image (Prisma Cloud): Debian 12 OS packages + jars found in the image
# ---------------------------------------------------------------------------
OS_PACKAGES = [
    # name, version, source package, license
    ("base-files", "12.4+deb12u2", "base-files", "GPL"),
    ("bash", "5.2.15-2+b2", "bash", "GPL-3.0"),
    ("coreutils", "9.1-1", "coreutils", "GPL-3.0"),
    ("dpkg", "1.21.22", "dpkg", "GPL-2.0"),
    ("apt", "2.6.1", "apt", "GPL-2.0"),
    ("tzdata", "2024a-0+deb12u1", "tzdata", "public-domain"),
    ("ca-certificates", "20230311", "ca-certificates", "MPL-2.0"),
    ("libc6", "2.36-9+deb12u1", "glibc", "LGPL-2.1"),
    ("libc-bin", "2.36-9+deb12u1", "glibc", "LGPL-2.1"),
    ("libssl3", "3.0.11-1~deb12u1", "openssl", "Apache-2.0"),
    ("openssl", "3.0.11-1~deb12u1", "openssl", "Apache-2.0"),
    ("libcurl4", "7.88.1-10+deb12u3", "curl", "curl"),
    ("curl", "7.88.1-10+deb12u3", "curl", "curl"),
    ("zlib1g", "1:1.2.13.dfsg-1", "zlib", "Zlib"),
    ("perl-base", "5.36.0-7", "perl", "Artistic-1.0"),
    ("liblzma5", "5.4.1-0.2", "xz-utils", "public-domain"),
    ("libzstd1", "1.5.4+dfsg2-5", "libzstd", "BSD-3-Clause"),
    ("libgcc-s1", "12.2.0-14", "gcc-12", "GPL-3.0"),
    ("libstdc++6", "12.2.0-14", "gcc-12", "GPL-3.0"),
    ("libsystemd0", "252.19-1~deb12u1", "systemd", "LGPL-2.1"),
    ("libpcre2-8-0", "10.42-1", "pcre2", "BSD-3-Clause"),
    ("libsqlite3-0", "3.40.1-2", "sqlite3", "public-domain"),
    ("ncurses-base", "6.4-4", "ncurses", "MIT"),
    ("sed", "4.9-1", "sed", "GPL-3.0"),
    ("grep", "3.8-5", "grep", "GPL-3.0"),
    ("tar", "1.34+dfsg-1.2+deb12u1", "tar", "GPL-3.0"),
    ("gzip", "1.12-1", "gzip", "GPL-3.0"),
    ("util-linux", "2.38.1-5+b1", "util-linux", "GPL-2.0"),
    ("openjdk-17-jre-headless", "17.0.8+7-1~deb12u1", "openjdk-17", "GPL-2.0-with-classpath-exception"),
]
# jars Prisma finds inside the image (overlap with Black Duck -> one finding, two sources)
IMAGE_JARS = [("log4j-core", "2.14.1", "/app/lib/log4j-core-2.14.1.jar"),
              ("spring-beans", "5.3.17", "/app/lib/spring-beans-5.3.17.jar"),
              ("netty-codec-http2", "4.1.94.Final", "/app/lib/netty-codec-http2-4.1.94.Final.jar")]

# package, version, cve, severity, cvss, vector, status, published, kev, risk factors, summary
PRISMA_VULNS = [
    ("curl", "7.88.1-10+deb12u3", "CVE-2023-38545", "critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed in 7.88.1-10+deb12u4", "2023-10-18", False,
     ["Critical severity", "Has fix", "Remote execution", "Attack complexity: low"], "Heap overflow in SOCKS5 proxy hostname handling."),
    ("curl", "7.88.1-10+deb12u3", "CVE-2023-38546", "low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "fixed in 7.88.1-10+deb12u4", "2023-10-18", False,
     ["Has fix"], "Cookie injection when a duplicated handle is used with no file."),
    ("openssl", "3.0.11-1~deb12u1", "CVE-2023-5678", "medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "fixed in 3.0.13-1~deb12u1", "2023-11-06", False,
     ["Has fix", "DoS - Low"], "Excessive time spent generating or checking long Diffie-Hellman parameters."),
    ("glibc", "2.36-9+deb12u1", "CVE-2023-4911", "high", 7.8, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "fixed in 2.36-9+deb12u3", "2023-10-03", True,
     ["High severity", "Has fix", "Exploit exists - in the wild", "Attack complexity: low"], "Buffer overflow in the dynamic loader's environment variable parsing."),
    ("zlib", "1:1.2.13.dfsg-1", "CVE-2023-45853", "critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "will not fix", "2023-10-14", False,
     ["Critical severity"], "Integer overflow in the bundled minizip code; distribution package not affected in normal use."),
    ("perl", "5.36.0-7", "CVE-2023-31484", "high", 8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "open", "2023-04-29", False,
     ["High severity"], "CPAN client downloads over TLS without verifying the server certificate."),
    # jars: same CVEs Black Duck reports -> de-duplication test
    ("log4j-core", "2.14.1", "CVE-2021-44228", "critical", 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "fixed in 2.15.0", "2021-12-10", True,
     ["Critical severity", "Has fix", "Remote execution", "Exploit exists - in the wild"], "JNDI lookups in log messages can load remote code."),
    ("spring-beans", "5.3.17", "CVE-2022-22965", "critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed in 5.3.18", "2022-04-01", True,
     ["Critical severity", "Has fix", "Remote execution", "Exploit exists - in the wild"], "Class loader manipulation through data binding."),
    ("netty-codec-http2", "4.1.94.Final", "CVE-2023-44487", "high", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "fixed in 4.1.100.Final", "2023-10-10", True,
     ["High severity", "Has fix", "DoS - High", "Exploit exists - in the wild"], "HTTP/2 rapid reset denial of service."),
]

# ---------------------------------------------------------------------------
# Coverity issues (static analysis). Security ones are what Scan keeps.
# ---------------------------------------------------------------------------
# cid, checker, type, category, impact, cwe, file, function, line, status, first detected, security?
COVERITY_ISSUES = [
    (10421, "SQLI", "SQL injection", "Insecure data handling", "High", "CWE-89", "src/main/java/com/orbit/opintel/repo/ReportRepository.java", "findByFilter", 88, "New", "2026-11-23", True),
    (10422, "PATH_MANIPULATION", "Filesystem path manipulation", "Insecure data handling", "High", "CWE-22", "src/main/java/com/orbit/opintel/export/ExportService.java", "writeExport", 141, "New", "2026-11-23", True),
    (10388, "HARDCODED_CREDENTIALS", "Hard-coded credentials", "Security best practices violations", "High", "CWE-798", "src/main/java/com/orbit/opintel/config/LegacyFtpConfig.java", "ftpClient", 34, "Triaged", "2026-10-02", True),
    (10423, "XSS", "Cross-site scripting", "Insecure data handling", "High", "CWE-79", "src/main/java/com/orbit/opintel/web/DashboardController.java", "renderWidget", 203, "New", "2026-11-23", True),
    (10301, "RISKY_CRYPTO", "Risky cryptographic hashing function", "Security best practices violations", "Medium", "CWE-327", "src/main/java/com/orbit/opintel/util/TokenUtil.java", "fingerprint", 57, "Triaged", "2026-08-14", True),
    (10424, "LOG_INJECTION", "Log injection", "Insecure data handling", "Medium", "CWE-117", "src/main/java/com/orbit/opintel/web/AuthController.java", "login", 72, "New", "2026-11-23", True),
    (10425, "UNSAFE_DESERIALIZATION", "Unsafe deserialization", "Insecure data handling", "High", "CWE-502", "src/main/java/com/orbit/opintel/cache/SessionCache.java", "load", 119, "New", "2026-11-23", True),
    (10290, "WEAK_PASSWORD_HASH", "Weak password hashing", "Security best practices violations", "Medium", "CWE-916", "src/main/java/com/orbit/opintel/auth/PasswordService.java", "hash", 41, "Dismissed (false positive)", "2026-07-30", True),
    (10426, "RESOURCE_LEAK", "Resource leak", "Resource leaks", "Medium", "CWE-404", "src/main/java/com/orbit/opintel/export/CsvWriter.java", "write", 66, "New", "2026-11-23", False),
    (10427, "FORWARD_NULL", "Explicit null dereferenced", "Null pointer dereferences", "Medium", "CWE-476", "src/main/java/com/orbit/opintel/service/AlertService.java", "notify", 152, "New", "2026-11-23", False),
    (10350, "DEADCODE", "Logically dead code", "Control flow issues", "Low", "CWE-561", "src/main/java/com/orbit/opintel/service/ScheduleService.java", "nextRun", 98, "Triaged", "2026-09-11", False),
    (10428, "UNUSED_VALUE", "Unused value", "Code maintainability issues", "Low", "CWE-563", "src/main/java/com/orbit/opintel/web/ReportController.java", "list", 45, "New", "2026-11-23", False),
    (10311, "GUARDED_BY_VIOLATION", "Data race condition", "Concurrent data access violations", "Medium", "CWE-366", "src/main/java/com/orbit/opintel/cache/MetricsCache.java", "update", 77, "New", "2026-08-21", False),
    (10429, "CALL_SUPER", "Missing call to superclass", "API usage errors", "Low", "CWE-573", "src/main/java/com/orbit/opintel/web/BaseFilter.java", "destroy", 23, "New", "2026-11-23", False),
]


def purl(group: str, artifact: str, version: str) -> str:
    return f"pkg:maven/{group}/{artifact}@{version}"


def lib_by_artifact(artifact: str):
    return next(l for l in LIBS if l[1] == artifact)


def stable_uuid(*parts: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "/".join(parts)))


# ---------------------------------------------------------------------------
# 1. Black Duck SBOM (CycloneDX 1.5 JSON)
# ---------------------------------------------------------------------------
def blackduck_sbom() -> dict:
    components, deps = [], {}
    root_ref = f"pkg:generic/orbit/{COMPONENT}@{VERSION}"
    for group, artifact, version, lic, direct, match, parent in LIBS:
        ref = purl(group, artifact, version)
        components.append({
            "type": "library",
            "bom-ref": ref,
            "group": group,
            "name": artifact,
            "version": version,
            "purl": ref,
            "scope": "optional" if artifact == "lombok" else "required",
            "licenses": [{"license": {"id": lic}}],
            "hashes": [{"alg": "SHA-1", "content": hashlib.sha1(ref.encode()).hexdigest()}],
            "properties": [
                {"name": "blackduck:matchType", "value": match},
                {"name": "blackduck:componentId", "value": stable_uuid("bd-component", group, artifact)},
                {"name": "blackduck:componentVersionId", "value": stable_uuid("bd-version", ref)},
            ],
        })
        deps.setdefault(ref, [])
        if direct or parent is None:
            deps.setdefault(root_ref, []).append(ref)
        else:
            p = lib_by_artifact(parent)
            deps.setdefault(purl(p[0], p[1], p[2]), []).append(ref)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{stable_uuid('sbom', COMPONENT, VERSION)}",
        "version": 1,
        "metadata": {
            "timestamp": ISO,
            "tools": {"components": [{"type": "application", "group": "Synopsys", "name": "Black Duck", "version": "2024.10.0"}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": COMPONENT, "version": VERSION, "purl": root_ref},
            "properties": [
                {"name": "orbit:product", "value": PRODUCT},
                {"name": "orbit:commit", "value": COMMIT},
                {"name": "orbit:buildId", "value": BUILD_ID},
                {"name": "blackduck:projectName", "value": f"{PRODUCT}-{COMPONENT}"},
                {"name": "blackduck:projectVersion", "value": VERSION},
                {"name": "synthetic", "value": "true"},
            ],
        },
        "components": components,
        "dependencies": [{"ref": r, "dependsOn": d} for r, d in deps.items()],
    }


# ---------------------------------------------------------------------------
# 2. Black Duck security report (CSV)
# ---------------------------------------------------------------------------
BD_COLUMNS = [
    "Project name", "Version", "Component id", "Component name", "Component version id",
    "Component version name", "Component origin id", "Component origin name", "Match type",
    "Vulnerability id", "Related vuln id", "Description", "Published on", "Updated on",
    "Base score", "Overall score", "Exploitability", "Impact", "CVSS Version", "Vector",
    "Vulnerability source", "Security Risk", "Solution available", "Workaround available",
    "Exploit available", "CWE Ids", "Fixed in version", "Remediation status", "URL",
]


def risk(score):
    if score is None:
        return "UNSCORED"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


def blackduck_security_rows() -> list[dict]:
    rows = []
    for artifact, vid, related, source, score, vector, cwe, published, fixed, kev, sol, exploit, summary in BD_VULNS:
        group, _, version, _, _, match, _ = lib_by_artifact(artifact)
        url = (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE")
               else f"https://blackduck.orbit.example/api/vulnerabilities/{vid}")
        rows.append({
            "Project name": f"{PRODUCT}-{COMPONENT}",
            "Version": VERSION,
            "Component id": stable_uuid("bd-component", group, artifact),
            "Component name": artifact,
            "Component version id": stable_uuid("bd-version", purl(group, artifact, version)),
            "Component version name": version,
            "Component origin id": f"{group}:{artifact}:{version}",
            "Component origin name": "maven",
            "Match type": match,
            "Vulnerability id": vid,
            "Related vuln id": related,
            "Description": summary,
            "Published on": published,
            "Updated on": "2026-11-21",
            "Base score": "" if score is None else f"{score:.1f}",
            "Overall score": "" if score is None else f"{score:.1f}",
            "Exploitability": "" if score is None else ("3.9" if "AC:L" in vector else "2.2"),
            "Impact": "" if score is None else ("6.0" if "S:C" in vector else "5.9" if "C:H" in vector else "3.6"),
            "CVSS Version": "" if score is None else "3.1",
            "Vector": vector,
            "Vulnerability source": source,
            "Security Risk": risk(score),
            "Solution available": str(sol).lower(),
            "Workaround available": "false",
            "Exploit available": str(exploit).lower(),
            "CWE Ids": cwe,
            "Fixed in version": fixed,
            "Remediation status": "NEW",
            "URL": url,
        })
    return rows


# ---------------------------------------------------------------------------
# 3. Prisma Cloud image scan (twistcli-style JSON): all OS packages + jars + vulns
# ---------------------------------------------------------------------------
def prisma_scan() -> dict:
    packages = [{"type": "os", "name": n, "version": v, "sourcePackage": s, "license": l} for n, v, s, l in OS_PACKAGES]
    packages += [{"type": "jar", "name": a, "version": v, "path": p,
                  "groupId": lib_by_artifact(a)[0], "license": "Apache-2.0"} for a, v, p in IMAGE_JARS]

    vulns = []
    for pkg, ver, cve, sev, cvss, vector, status, published, kev, factors, summary in PRISMA_VULNS:
        vulns.append({
            "id": cve, "status": status, "cvss": cvss, "vector": vector, "severity": sev,
            "description": summary, "packageName": pkg, "packageVersion": ver,
            "packageType": "jar" if pkg in {j[0] for j in IMAGE_JARS} else "os",
            "link": f"https://security-tracker.debian.org/tracker/{cve}" if pkg not in {j[0] for j in IMAGE_JARS}
                    else f"https://nvd.nist.gov/vuln/detail/{cve}",
            "riskFactors": factors, "publishedDate": f"{published}T00:00:00Z", "discoveredDate": ISO,
            "exploit": "in-the-wild" if kev else "", "fixDate": None,
        })

    dist = {s: sum(1 for v in vulns if v["severity"] == s) for s in ("critical", "high", "medium", "low")}
    dist["total"] = len(vulns)
    return {
        "results": [{
            "id": IMAGE_DIGEST,
            "name": IMAGE,
            "distro": "Debian GNU/Linux 12 (bookworm)",
            "distroRelease": "bookworm",
            "digest": IMAGE_DIGEST,
            "labels": {"org.opencontainers.image.revision": COMMIT,
                       "org.opencontainers.image.version": VERSION,
                       "com.orbit.build-id": BUILD_ID, "synthetic": "true"},
            "collections": ["OpIntel"],
            "packages": packages,
            "vulnerabilities": vulns,
            "vulnerabilityDistribution": dist,
            "compliances": [],
            "complianceDistribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "scanTime": ISO,
        }],
        "consoleURL": "https://prisma.orbit.example/#!/monitor/vulnerabilities/images/ci",
    }


PRISMA_COLUMNS = ["Registry", "Repository", "Tag", "Id", "Distro", "Type", "CVE ID", "Severity",
                  "Packages", "Source Package", "Package Version", "Package License", "CVSS", "Vector",
                  "Fix Status", "Risk Factors", "Exploit", "Description", "Published", "Discovered",
                  "Package Path", "Vulnerability Link"]


def prisma_rows(scan: dict) -> list[dict]:
    res = scan["results"][0]
    registry, rest = IMAGE.split("/", 1)
    repo, tag = rest.rsplit(":", 1)
    pkg_index = {p["name"]: p for p in res["packages"]}
    src_index = {p["sourcePackage"]: p for p in res["packages"] if p["type"] == "os"}
    rows = []
    for v in res["vulnerabilities"]:
        p = pkg_index.get(v["packageName"]) or src_index.get(v["packageName"], {})
        rows.append({
            "Registry": registry, "Repository": repo, "Tag": tag, "Id": res["id"], "Distro": res["distro"],
            "Type": "image", "CVE ID": v["id"], "Severity": v["severity"],
            "Packages": v["packageName"],
            "Source Package": p.get("sourcePackage", v["packageName"]),
            "Package Version": v["packageVersion"], "Package License": p.get("license", ""),
            "CVSS": v["cvss"], "Vector": v["vector"], "Fix Status": v["status"],
            "Risk Factors": "; ".join(v["riskFactors"]), "Exploit": v["exploit"],
            "Description": v["description"], "Published": v["publishedDate"][:10],
            "Discovered": v["discoveredDate"], "Package Path": p.get("path", ""), "Vulnerability Link": v["link"],
        })
    return rows


# ---------------------------------------------------------------------------
# 4. Coverity report (PDF)
# ---------------------------------------------------------------------------
def coverity_pdf(path: Path) -> dict:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=7.5, leading=9)
    h1, h2, body = styles["Title"], styles["Heading2"], styles["BodyText"]

    sec = [i for i in COVERITY_ISSUES if i[11]]
    qual = [i for i in COVERITY_ISSUES if not i[11]]
    outstanding = [i for i in COVERITY_ISSUES if not i[9].startswith("Dismissed")]
    by_impact = {k: sum(1 for i in COVERITY_ISSUES if i[4] == k) for k in ("High", "Medium", "Low")}
    totals = {"total": len(COVERITY_ISSUES), "security": len(sec), "quality": len(qual),
              "outstanding": len(outstanding), "dismissed": len(COVERITY_ISSUES) - len(outstanding),
              "new_in_snapshot": sum(1 for i in COVERITY_ISSUES if i[10] == "2026-11-23"), **by_impact}

    grid = TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a5f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f8")]),
    ])

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.drawString(15 * mm, 8 * mm, f"Coverity Static Analysis  |  {COMPONENT} {VERSION}  |  SYNTHETIC SAMPLE DATA")
        canvas.drawRightString(doc.pagesize[0] - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    story = [
        Paragraph("Coverity Static Analysis Report", h1),
        Paragraph("<b>SYNTHETIC SAMPLE DATA, for parser and agent testing only</b>", body),
        Spacer(1, 6),
        Table([
            ["Project", f"{PRODUCT} / {COMPONENT}"], ["Stream", f"{COMPONENT}-main"],
            ["Snapshot ID", "88412"], ["Version", VERSION], ["Commit", COMMIT], ["Build ID", BUILD_ID],
            ["Analysis date", SCAN_TIME.strftime("%Y-%m-%d %H:%M UTC")], ["Analysis version", "Coverity 2024.9.1"],
            ["Language", "Java"], ["Lines of code analysed", "48,317"],
        ], colWidths=[45 * mm, 150 * mm], style=TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e7eef6")), ("FONTSIZE", (0, 0), (-1, -1), 8.5)])),
        Spacer(1, 10),
        Paragraph("Summary", h2),
        Table([
            ["Total issues", "Security", "Quality", "Outstanding", "Dismissed", "New in snapshot", "High", "Medium", "Low"],
            [totals["total"], totals["security"], totals["quality"], totals["outstanding"], totals["dismissed"],
             totals["new_in_snapshot"], totals["High"], totals["Medium"], totals["Low"]],
        ], style=grid),
        Spacer(1, 10),
        Paragraph("Security issues by CWE", h2),
        Table([["CWE", "Type", "Count"]] + [[i[5], i[2], 1] for i in sec], style=grid),
        PageBreak(),
        Paragraph("Issue details", h2),
    ]
    header = ["CID", "Checker", "Type", "Category", "Impact", "CWE", "File", "Function", "Line", "Status", "First detected"]
    rows = [header] + [[str(i[0]), Paragraph(i[1], small), Paragraph(i[2], small), Paragraph(i[3], small), i[4], i[5],
                        Paragraph(i[6], small), i[7], str(i[8]), Paragraph(i[9], small), i[10]] for i in COVERITY_ISSUES]
    story.append(Table(rows, repeatRows=1, style=grid,
                       colWidths=[13*mm, 38*mm, 30*mm, 30*mm, 13*mm, 16*mm, 55*mm, 22*mm, 10*mm, 25*mm, 20*mm]))

    SimpleDocTemplate(str(path), pagesize=landscape(A4), leftMargin=12*mm, rightMargin=12*mm,
                      topMargin=12*mm, bottomMargin=14*mm, title=f"Coverity report {COMPONENT} {VERSION}",
                      author="Coverity (synthetic)").build(story, onFirstPage=footer, onLaterPages=footer)
    return totals


# ---------------------------------------------------------------------------
def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


def main(out: Path) -> None:
    (out / "blackduck").mkdir(parents=True, exist_ok=True)
    (out / "prisma").mkdir(exist_ok=True)
    (out / "coverity").mkdir(exist_ok=True)
    base = f"{COMPONENT}_{VERSION}"

    sbom = blackduck_sbom()
    (out / "blackduck" / f"{base}_sbom.cdx.json").write_text(json.dumps(sbom, indent=2))
    bd_rows = blackduck_security_rows()
    write_csv(out / "blackduck" / f"{base}_security.csv", BD_COLUMNS, bd_rows)

    scan = prisma_scan()
    (out / "prisma" / f"{base}_image_scan.json").write_text(json.dumps(scan, indent=2))
    pr_rows = prisma_rows(scan)
    write_csv(out / "prisma" / f"{base}_vulnerabilities.csv", PRISMA_COLUMNS, pr_rows)

    totals = coverity_pdf(out / "coverity" / f"{base}_coverity_report.pdf")

    # expected values, so parser tests can assert against them
    expected = {
        "build": {"product": PRODUCT, "component": COMPONENT, "version": VERSION, "commit": COMMIT, "build_id": BUILD_ID},
        "blackduck_sbom_components": len(sbom["components"]),
        "blackduck_security_rows": len(bd_rows),
        "prisma_packages": len(scan["results"][0]["packages"]),
        "prisma_os_packages": len(OS_PACKAGES),
        "prisma_vulnerabilities": len(pr_rows),
        "coverity_totals": totals,
        "coverity_security_cids": [i[0] for i in COVERITY_ISSUES if i[11]],
        "cves_in_both_blackduck_and_prisma": sorted({r["Vulnerability id"] for r in bd_rows} & {r["CVE ID"] for r in pr_rows}),
        "cisa_kev_cves": sorted({v[1] for v in BD_VULNS if v[9]} | {v[2] for v in PRISMA_VULNS if v[8]}),
        "unscored": [v[1] for v in BD_VULNS if v[4] is None],
    }
    (out / "expected.json").write_text(json.dumps(expected, indent=2))
    print(json.dumps(expected, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "output")
