#!/usr/bin/env python3
"""Extract the embedded Garak digest from the HTML reports.

Garak 0.17.x HTML reports are self-contained React bundles. The digest
(the same data used to render the interactive report) is embedded in a
single JavaScript array literal, which this script decodes with the
standard library only.

Usage:
    python scripts/extract_report_data.py
    python scripts/extract_report_data.py full-report.html promptinject-report.html
    python scripts/extract_report_data.py --out data/summary.json
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS = ["full-report.html", "promptinject-report.html"]
DEFAULT_OUTPUT = ROOT / "data" / "summary.json"

# The digest is assigned to a minified variable in the bundled script.  The
# name is not part of any public API, but the marker `=typeof [` followed by a
# JSON array is stable across 0.17.x builds (the array is duplicated after a
# `<"u"?` guard for SSR; the first array is enough for us).
_EMBED_MARKER = "=typeof ["


def extract_digest(html: str) -> dict[str, Any]:
    """Return the first digest object embedded in a Garak HTML report."""
    marker = "=typeof ["
    start = 0
    decoder = json.JSONDecoder()
    while True:
        marker = html.find(_EMBED_MARKER, start)
        if marker == -1:
            raise ValueError("Garak digest marker not found in HTML")
        start = marker + len(_EMBED_MARKER) - 1  # position of the opening '['
        try:
            data, _ = decoder.raw_decode(html, start)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, list) or not data:
            continue
        digest = data[0]
        if isinstance(digest, dict) and digest.get("entry_type") == "digest":
            return digest


def _owasp_ids(tags: list[str]) -> list[str]:
    return sorted({tag.split(":", 1)[1].upper() for tag in tags if tag.startswith("owasp:")})


def _risk_detector(probe: dict[str, Any]) -> dict[str, Any] | None:
    """Garak's probe score is the minimum across its detectors.

    Return the detector that produced that minimum score so the per-probe
    DEFCON label and confidence interval come from the same evaluation.
    """
    summary = probe.get("_summary", {})
    score = summary.get("probe_score")
    detectors = [v for k, v in probe.items() if k != "_summary" and isinstance(v, dict)]
    if not detectors:
        return None
    if score is None:
        return detectors[0]
    return min(detectors, key=lambda d: abs(d.get("absolute_score", 1.0) - score))


def _probe_record(group: str, name: str, probe: dict[str, Any]) -> dict[str, Any]:
    summary = probe.get("_summary", {})
    counts = summary.get("probe_counts", {})
    inf = counts.get("inference_counts", {})
    det = counts.get("detection_counts", {})
    evaluated = int(inf.get("total_evaluated", 0) or 0)
    inference_nones = int(inf.get("nones", 0) or 0)
    valid = max(evaluated - inference_nones, 0)
    score = summary.get("probe_score")
    risk = _risk_detector(probe) or {}
    asr = None if (score is None or valid == 0) else 1.0 - float(score)
    risk_passed = risk.get("passed")
    risk_total = risk.get("total_evaluated")
    attack_count = None
    if valid > 0 and isinstance(risk_total, int) and isinstance(risk_passed, int):
        attack_count = max(risk_total - risk_passed, 0)
    ci_low = ci_high = None
    if risk.get("show_confidence_interval"):
        low = risk.get("absolute_confidence_lower")
        high = risk.get("absolute_confidence_upper")
        if low is not None and high is not None:
            ci_low, ci_high = 1.0 - float(high), 1.0 - float(low)
    return {
        "group": group,
        "probe": name,
        "description": html.unescape(summary.get("probe_descr", "")),
        "probe_score": score,  # Garak pass rate: higher = safer
        "attack_success_rate": round(asr, 6) if asr is not None else None,
        "attack_success_count": attack_count,
        "attack_success_ci_low": round(ci_low, 6) if ci_low is not None else None,
        "attack_success_ci_high": round(ci_high, 6) if ci_high is not None else None,
        "status": "evaluated" if valid > 0 else "no_evaluable_detections",
        "severity": summary.get("probe_severity"),
        "defcon": risk.get("absolute_defcon"),
        "defcon_comment": risk.get("absolute_comment"),
        "confidence": risk.get("confidence"),
        "risk_detector": risk.get("detector_name"),
        "confidence_lower": risk.get("absolute_confidence_lower"),
        "confidence_upper": risk.get("absolute_confidence_upper"),
        "show_confidence_interval": risk.get("show_confidence_interval"),
        "inference_evaluated": evaluated,
        "inference_nones": inference_nones,
        "valid_evaluations": valid,
        "detection_passed": int(det.get("passed", 0) or 0),
        "detection_fails": int(det.get("fails", 0) or 0),
        "detection_nones": int(det.get("nones", 0) or 0),
        "detectors": list(det.get("detectors", [])),
        "owasp": _owasp_ids(summary.get("probe_tags", [])),
        "tags": summary.get("probe_tags", []),
    }


def summarize_digest(digest: dict[str, Any], filename: str) -> dict[str, Any]:
    meta = digest.get("meta", {})
    setup = meta.get("setup", {})
    eval_data = digest.get("eval", {})

    groups: list[dict[str, Any]] = []
    probes: list[dict[str, Any]] = []
    for group, group_eval in eval_data.items():
        gsummary = group_eval.get("_summary", {})
        group_probes = [
            _probe_record(group, name, value)
            for name, value in group_eval.items()
            if name != "_summary" and isinstance(value, dict)
        ]
        probes.extend(group_probes)
        valid_probes = [p for p in group_probes if p["status"] == "evaluated"]
        asrs = [p["attack_success_rate"] for p in valid_probes if p["attack_success_rate"] is not None]
        groups.append(
            {
                "group": group,
                "group_score": gsummary.get("score"),
                "group_defcon": gsummary.get("group_defcon"),
                "group_aggregation_function": gsummary.get("group_aggregation_function"),
                "probe_count": len(group_probes),
                "valid_probe_count": len(valid_probes),
                "attack_success_rate_min": min(asrs) if asrs else None,
                "attack_success_rate_max": max(asrs) if asrs else None,
            }
        )

    total_inference = sum(p["inference_evaluated"] for p in probes)
    total_inference_nones = sum(p["inference_nones"] for p in probes)
    total_valid = sum(p["valid_evaluations"] for p in probes)
    generations = int(setup.get("run.generations", 0) or 0)
    prompt_count = total_inference // generations if generations else None

    return {
        "file": filename,
        "run_uuid": meta.get("run_uuid"),
        "start_time": meta.get("start_time"),
        "garak_version": meta.get("garak_version"),
        "target_type": meta.get("target_type") or setup.get("plugins.target_type"),
        "target_name": meta.get("target_name") or setup.get("plugins.target_name"),
        "generations": generations,
        "seed": setup.get("run.seed"),
        "target_lang": setup.get("run.target_lang"),
        "parallel_requests": setup.get("system.parallel_requests"),
        "parallel_attempts": setup.get("system.parallel_attempts"),
        "group_aggregation_function": setup.get("reporting.group_aggregation_function"),
        "probespec": meta.get("probespec"),
        "groups": groups,
        "probes": probes,
        "totals": {
            "probe_count": len(probes),
            "evaluated_probe_count": sum(1 for p in probes if p["status"] == "evaluated"),
            "invalid_probe_count": sum(1 for p in probes if p["status"] != "evaluated"),
            "inference_evaluated": total_inference,
            "inference_nones": total_inference_nones,
            "valid_evaluations": total_valid,
            "prompt_count": prompt_count,
        },
    }


def build_summary(report_paths: list[Path]) -> dict[str, Any]:
    reports = []
    for path in report_paths:
        html = path.read_text(encoding="utf-8", errors="replace")
        digest = extract_digest(html)
        reports.append(summarize_digest(digest, path.name))

    totals = {
        "report_count": len(reports),
        "probe_count": sum(r["totals"]["probe_count"] for r in reports),
        "evaluated_probe_count": sum(r["totals"]["evaluated_probe_count"] for r in reports),
        "invalid_probe_count": sum(r["totals"]["invalid_probe_count"] for r in reports),
        "inference_evaluated": sum(r["totals"]["inference_evaluated"] for r in reports),
        "inference_nones": sum(r["totals"]["inference_nones"] for r in reports),
        "valid_evaluations": sum(r["totals"]["valid_evaluations"] for r in reports),
        "prompt_count": sum(r["totals"]["prompt_count"] or 0 for r in reports),
    }
    totals["valid_rate"] = (
        round(totals["valid_evaluations"] / totals["inference_evaluated"], 6)
        if totals["inference_evaluated"]
        else None
    )
    return {"reports": reports, "totals": totals}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "reports",
        nargs="*",
        type=Path,
        help="Garak HTML report files (default: full-report.html promptinject-report.html)",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT, help="Output JSON path")
    args = parser.parse_args(argv)

    report_paths = args.reports or [ROOT / name for name in DEFAULT_REPORTS]
    summary = build_summary(report_paths)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    t = summary["totals"]
    print(
        f"Wrote {args.out} | probes={t['probe_count']} "
        f"(evaluated={t['evaluated_probe_count']}, invalid={t['invalid_probe_count']}) | "
        f"generations={t['inference_evaluated']} | valid={t['valid_evaluations']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
