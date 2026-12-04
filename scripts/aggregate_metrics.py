#!/usr/bin/env python3
"""
Aggregate scanner reports against the ground-truth vulnerability set and
compute the four experiment metrics per tool:

  - detection coverage: how many of the expected (ground-truth) vulnerabilities
    in the tool's category were detected
  - findings total: all raw findings the tool reported
  - true / false positives: findings that do / do not map to a ground-truth item
  - signal-to-noise: true positives / total findings

This is the FIRST version. It will be refined once we see each tool's real
output format on the first pipeline run.

Usage:
  python scripts/aggregate_metrics.py \
      --ground-truth ground-truth/vulnerabilities.json \
      --gitleaks gitleaks-report.json \
      --trivy trivy-report.json \
      --sonar sonar-issues.json \
      --out results/metrics.csv
"""
import argparse
import csv
import json
import os
from collections import defaultdict


def load_json(path):
    if not path or not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def basename(path):
    return os.path.basename(path.replace("\\", "/")) if path else ""


def parse_gitleaks(report, gt_secrets):
    """Return (detected_gt_ids, total_findings, false_positives)."""
    if not report:
        return set(), 0, 0
    findings = report if isinstance(report, list) else report.get("findings", [])
    gt_files = {basename(v["file"]): v["id"] for v in gt_secrets}
    detected, fp = set(), 0
    for f in findings:
        f_file = basename(f.get("File") or f.get("file") or "")
        if f_file in gt_files:
            detected.add(gt_files[f_file])
        else:
            fp += 1
    return detected, len(findings), fp


def parse_trivy(report, gt_deps):
    """Return (detected_gt_ids, total_findings, non_seeded_findings)."""
    if not report:
        return set(), 0, 0
    results = report.get("Results", []) or []
    seeded = {}
    for v in gt_deps:
        pkg, ver = v["symbol"].split("@")
        seeded[(pkg.lower(), ver)] = v["id"]
    detected, total, non_seeded = set(), 0, 0
    for res in results:
        for vuln in res.get("Vulnerabilities", []) or []:
            total += 1
            key = (vuln.get("PkgName", "").lower(), vuln.get("InstalledVersion", ""))
            if key in seeded:
                detected.add(seeded[key])
            else:
                non_seeded += 1
    return detected, total, non_seeded


def parse_sonar(report, gt_code):
    """Return (detected_gt_ids, total_findings, false_positives).
    Expects SonarCloud issues/hotspots API JSON (issues[] with component + rule)."""
    if not report:
        return set(), 0, 0
    issues = report.get("issues", []) if isinstance(report, dict) else report
    gt_files = defaultdict(list)
    for v in gt_code:
        gt_files[basename(v["file"])].append(v["id"])
    detected, fp = set(), 0
    for issue in issues:
        comp = issue.get("component", "")
        f_file = basename(comp.split(":")[-1])
        if f_file in gt_files:
            # coarse: credit all GT items in that file (refined later by line/rule)
            for gid in gt_files[f_file]:
                detected.add(gid)
        else:
            fp += 1
    return detected, len(issues), fp


def metrics_row(tool, category, expected, detected, total, fp):
    coverage = (len(detected) / expected * 100) if expected else 0.0
    tp = len(detected)
    s2n = (tp / total * 100) if total else 0.0
    return {
        "tool": tool,
        "category": category,
        "expected_gt": expected,
        "detected_gt": tp,
        "coverage_pct": round(coverage, 1),
        "total_findings": total,
        "false_positives": fp,
        "signal_to_noise_pct": round(s2n, 1),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ground-truth", required=True)
    ap.add_argument("--gitleaks")
    ap.add_argument("--trivy")
    ap.add_argument("--sonar")
    ap.add_argument("--out", default="results/metrics.csv")
    args = ap.parse_args()

    gt = load_json(args.ground_truth)
    vulns = gt["vulnerabilities"]
    gt_code = [v for v in vulns if v["category"] == "code_quality"]
    gt_secrets = [v for v in vulns if v["category"] == "secrets"]
    gt_deps = [v for v in vulns if v["category"] == "dependencies"]

    rows = []

    g_det, g_total, g_fp = parse_gitleaks(load_json(args.gitleaks), gt_secrets)
    rows.append(metrics_row("gitleaks", "secrets", len(gt_secrets), g_det, g_total, g_fp))

    t_det, t_total, t_ns = parse_trivy(load_json(args.trivy), gt_deps)
    rows.append(metrics_row("trivy", "dependencies", len(gt_deps), t_det, t_total, t_ns))

    s_det, s_total, s_fp = parse_sonar(load_json(args.sonar), gt_code)
    rows.append(metrics_row("sonarcloud", "code_quality", len(gt_code), s_det, s_total, s_fp))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"{'tool':<12}{'category':<14}{'coverage':>10}{'findings':>10}{'FP':>6}{'S2N':>8}")
    for r in rows:
        print(f"{r['tool']:<12}{r['category']:<14}"
              f"{r['coverage_pct']:>9}%{r['total_findings']:>10}"
              f"{r['false_positives']:>6}{r['signal_to_noise_pct']:>7}%")
    print(f"\nWritten: {args.out}")


if __name__ == "__main__":
    main()
