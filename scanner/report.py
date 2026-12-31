"""
scanner.report — Parse Trivy FS JSON reports into structured findings.
"""
from scanner.config import SEVERITY_THRESHOLD
from scanner.logging_setup import logger
from scanner.utils import get_severity_weight


def _extract_cvss_v3(vuln):
    """Extract CVSS v3 base score as float, preferring nvd then ghsa."""
    cvss = vuln.get("CVSS") or {}
    for preferred in ("nvd", "ghsa"):
        source = cvss.get(preferred) or {}
        if source.get("V3Score") is not None:
            try:
                return float(source["V3Score"])
            except (TypeError, ValueError):
                pass
    for source in cvss.values():
        if isinstance(source, dict) and source.get("V3Score") is not None:
            try:
                return float(source["V3Score"])
            except (TypeError, ValueError):
                pass
    return 0.0


def parse_report(repo_name, report_data, severity_threshold=None):
    """Parse Trivy JSON report and extract vulnerabilities above severity threshold."""
    findings = []
    seen = set()
    results = (report_data or {}).get("Results") or []

    effective_threshold = (severity_threshold or SEVERITY_THRESHOLD).upper()
    threshold_weight = get_severity_weight(effective_threshold)

    severity_breakdown = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
        "UNSPECIFIED": 0
    }

    for result in results:
        target = result.get("Target") or ""
        for vuln in result.get("Vulnerabilities") or []:
            raw_sev = (vuln.get("Severity") or "UNSPECIFIED").upper()
            severity = "UNSPECIFIED" if raw_sev == "UNKNOWN" else raw_sev
            vuln_weight = get_severity_weight(severity)

            if vuln_weight < threshold_weight:
                continue

            cve = vuln.get("VulnerabilityID") or ""
            pkg_name = vuln.get("PkgName") or ""
            installed = vuln.get("InstalledVersion") or ""

            if pkg_name and installed:
                dep_label = f"{pkg_name}@{installed}"
            else:
                dep_label = pkg_name or installed or target
            if target and dep_label != target:
                dependency = f"{dep_label} ({target})"
            else:
                dependency = dep_label

            dedup_key = (cve, dependency)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            raw_desc = vuln.get("Description") or vuln.get("Title") or "No description available."
            description = raw_desc[:250] + "..." if len(raw_desc) > 250 else raw_desc

            severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1
            findings.append({
                "cve": cve,
                "dependency": dependency,
                "severity": severity,
                "cvssv3_score": _extract_cvss_v3(vuln),
                "description": description,
            })

    logger.info(
        f"Scan complete for {repo_name}. "
        f"Found {len(findings)} vulnerabilities matching threshold {effective_threshold}."
    )
    return {
        "repo_name": repo_name,
        "findings": findings,
        "severity_breakdown": severity_breakdown
    }


def parse_trivy_detailed(report_data, min_severity="HIGH", ignore_unfixed=False):
    """Extract structured vulnerability records from Trivy JSON for AI remediation briefs."""
    detailed = []
    seen = set()
    threshold_weight = get_severity_weight(min_severity)

    for result in (report_data or {}).get("Results") or []:
        target = result.get("Target") or ""
        for vuln in result.get("Vulnerabilities") or []:
            raw_sev = (vuln.get("Severity") or "UNSPECIFIED").upper()
            severity = "UNSPECIFIED" if raw_sev == "UNKNOWN" else raw_sev
            if get_severity_weight(severity) < threshold_weight:
                continue

            cve = vuln.get("VulnerabilityID") or ""
            pkg_name = vuln.get("PkgName") or ""
            installed = vuln.get("InstalledVersion") or ""
            fixed = (vuln.get("FixedVersion") or "").strip()

            if ignore_unfixed and not fixed:
                continue

            dedup_key = (cve, pkg_name, installed, target)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            raw_title = (vuln.get("Title") or "").strip()
            raw_desc = (vuln.get("Description") or raw_title or "No description available.").strip()
            description = raw_desc[:400] + "..." if len(raw_desc) > 400 else raw_desc

            detailed.append({
                "cve": cve,
                "pkg_name": pkg_name,
                "installed_version": installed,
                "fixed_version": fixed,
                "target": target,
                "severity": severity,
                "title": raw_title[:200],
                "description": description,
            })

    return detailed
