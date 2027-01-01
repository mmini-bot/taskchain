"""The `check` CLI command (SPEC 6.2, 7.3, 7.4)."""

import sys

from . import canon
from .loader import (
    InputError, load_bundle, load_trust, load_report,
)
from .check import Checker


def _scope(bundle, trust):
    allrecs = {}
    allrecs.update(trust.records)
    allrecs.update(bundle.records)
    records = sorted(d.hex() for d in allrecs.keys())
    bodies = sorted(d.hex() for d, r in allrecs.items()
                    if len(r.body_raw) > 0)
    trust_rows = sorted(bundle.all_trust_files, key=lambda r: r["digest"])
    trust_rows = [{"digest": r["digest"], "file": r["file"]} for r in trust_rows]
    return {"records": records, "bodies": bodies, "trust": trust_rows}


def _sort_errors(errors):
    return sorted(errors, key=lambda e: (e["file"], e["offset"], e["code"]))


def _sort_ignored(ignored):
    return sorted(ignored, key=lambda r: r["file"])


def run_check(bundle_dir, trust_dir=None, report_paths=None, exchanged=False,
              relied=None, max_level=3, item_filter=None, diagnose=False):
    """Run check and return (report_bytes, exit_code)."""
    try:
        bundle = load_bundle(bundle_dir)
        trust = load_trust(trust_dir, bundle)
        reports = []
        for i, path in enumerate(report_paths or [], start=1):
            reports.append(load_report(i, path, bundle))
    except InputError as e:
        sys.stderr.write("taskchain: %s\n" % e)
        return None, 5
    except Exception as e:
        sys.stderr.write("taskchain: I/O error: %s\n" % e)
        return None, 5

    errors = _sort_errors(bundle.errors)
    ignored = _sort_ignored(bundle.ignored)
    scope = _scope(bundle, trust)
    if errors and not diagnose:
        report = {
            "v": 1,
            "authority": "suppressed",
            "level": max_level,
            "scope": scope,
            "errors": errors,
            "ignored": ignored,
            "comparisons": [],
            "alignment": [],
            "items": [],
        }
        return canon.dump_bytes(report), 4

    checker = Checker(bundle, trust, reports, exchanged=exchanged,
                      relied=relied or [], max_level=max_level,
                      item_filter=item_filter, diagnose=diagnose)
    result = checker.run()
    items = result["items"]
    comparisons = result["comparisons"]
    alignment = result["alignment"]
    if item_filter is not None:
        items = [it for it in items if it["id"] == item_filter or
                 any(it["id"].endswith(item_filter) for _ in (0,))]
    authority = "diagnostic" if diagnose else "checked"
    report = {
        "v": 1,
        "authority": authority,
        "level": max_level,
        "scope": scope,
        "errors": errors,
        "ignored": ignored,
        "comparisons": comparisons,
        "alignment": alignment,
        "items": items,
    }
    raw = canon.dump_bytes(report)
    if errors:
        return raw, 4
    # exit code (SPEC 7.4)
    mismatch = result.get("alignment_fail", False)
    rejected = False
    pending = False
    for it in items:
        for acc in it["acceptances"]:
            v = acc["verdict"]
            if v == "mismatch":
                mismatch = True
            elif v == "rejected":
                rejected = True
            elif v == "pending":
                pending = True
        if it["invalid"]:
            rejected = True
        if it["undetermined"]:
            pending = True
        if it["owner"]["key"] == "":
            pending = True
        if it["position"]["kind"] == "unavailable":
            pending = True
        if it["local"]["kind"] == "unavailable":
            pending = True
    if mismatch:
        code = 3
    elif rejected:
        code = 2
    elif pending:
        code = 1
    else:
        code = 0
    return raw, code
