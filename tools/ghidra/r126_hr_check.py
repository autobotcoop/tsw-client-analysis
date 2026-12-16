"""READ_ONLY CHECK: the check HR of the hand reviews (step (c9) of HISTORY.md line 1401 NEXT (c)).

Purpose: the saved check of casts (c115) (HISTORY.md line 1389), (c126) (line 1396), (c130),
(c134) and (c135) (line 1401): it shows whether a review record stands for every credit-eligible
function of the three classes ALIGNMENT, LEA_ESP and BOTH, for every member of the subclass of
r124 (barred and barred-dependent members too, (c130)) and for every function of r132 (conduct
(c137)), and whether every credited review shortfall is resolved. A barred or barred-dependent
function of the three classes without a review is listed, not a failure (HR2). The subclass has
its five figures (c130); its members stand in no credited review population. Every open item (a
missing review, an unresolved credited shortfall) carries `check3_blocker` false and
`check4_adoption_blocker` true; the result as a whole carries both fields (c135). Fixture cases
HR1, HR2 (HISTORY.md line 1389 (ix)) and HR3-HR8 (line 1401 (viii)).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses only the standard library; nothing newer than 3.13.

Inputs (each by path with its SHA-256; STOP unless the file has it): --variants, the classify
result of tools/ghidra/r119_variants.py; --barred, the barred file that result names (held to
the SHA-256 the result records); --reviews, a JSON list of the functions with a review record
(optional; not given: none); --credit, the credit record of tools/ghidra/r137_credit.py with its
`shortfalls` (optional; not given: one open item, since no shortfall can be shown resolved).
Every shortfall the credit record lists is an unresolved one (no resolution is recorded there).
Output: one new file <out-dir>/r126_hr_check_<UTC>.json with run_manifest and `outputs`. Exit 0
the check passes; 2 it fails (the result written, the missing reviews and open items named); 1 a
STOP (nothing written). Names, layout and exit codes are Opus-derived.

Command line:
    tools/.venv/Scripts/python.exe -I tools/ghidra/r126_hr_check.py --variants <file> <sha256>
        --barred <file> <sha256> [--reviews <file> <sha256>] [--credit <file> <sha256>]
        [--out-dir C:/TSW_Analysis/Ledger]
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import sys
from collections.abc import Sequence

ARTIFACT = "r126_hr_check"
THREE = ("ALIGNMENT", "LEA_ESP", "BOTH")
MISSING = "MISSING_REVIEW"
SHORTFALL = "UNRESOLVED_CREDITED_SHORTFALL"
NO_CREDIT = "CREDIT_RECORD_NOT_GIVEN"


class CheckStop(SystemExit):
    """A STOP: the message names the case; nothing is written."""

    def __init__(self, message: str) -> None:
        super().__init__(f"[STOP] check HR: {message}")
        self.message = message


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def load_pinned(name: str, given: Sequence[str] | None) -> tuple[object, dict] | None:
    """A JSON input that must have the SHA-256 given; None when the input is not given."""
    if given is None:
        return None
    path, want = given
    if not os.path.isfile(path) or sha256_file(path) != want.lower():
        raise CheckStop(f"the {name} input does not have the SHA-256 given")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle), {"file": os.path.basename(path), "sha256": want.lower()}


def open_item(kind: str, **fields: object) -> dict:
    """(c135), HR8: an open item with its two fields."""
    return {"kind": kind, **fields, "check3_blocker": False, "check4_adoption_blocker": True}


def own_check(result: dict, barred: set, dependent: set) -> list[str]:
    """HR6: the five figures add up; no barred or barred-dependent member is credited-reviewed;
    no member of the subclass stands in the credited review population."""
    failures = []
    f = result["subclass_figures"]
    if f["barred"] + f["barred_dependent"] + f["neither"] != f["raw"]:
        failures.append("the subclass figures do not add up to raw")
    if f["credited_reviewed"] > f["reviewed"]:
        failures.append("credited-reviewed exceeds reviewed")
    credited = set(result["subclass_credited_reviewed"])
    if credited & (barred | dependent):
        failures.append("a barred or barred-dependent member is counted in credited-reviewed")
    if set(result["subclass"]) & set(result["credited_review_population"]):
        failures.append("a member of the subclass stands in the credited review population")
    if len(credited) != f["credited_reviewed"]:
        failures.append("credited-reviewed is not the count of its members")
    return failures


def form_result(variants: dict, barred: set, dependent: set, reviews: set,
                credit: dict | None) -> dict:
    """The check: the required functions, the missing reviews, the open items, the figures."""
    functions = variants["functions"]
    three = {k for k, f in functions.items() if f.get("class") in THREE}
    credit_eligible = sorted(three - barred - dependent)
    review_list = variants["review_list"]
    if review_list["credit_eligible_three_classes"] != credit_eligible:
        raise CheckStop("the variant result's credit-eligible list is not the three classes less "
                        "the barred and barred-dependent functions")
    subclass = sorted(review_list["subclass_apart"])
    r132 = sorted(review_list["r132_apart"])
    groups = {"credit_eligible_three_classes": credit_eligible, "subclass": subclass,
              "r132": r132}
    missing = [{"function": k, "group": g} for g, members in groups.items()
               for k in members if k not in reviews]
    listed = [{"function": k, "barred": k in barred, "barred_dependent": k in dependent,
               "reviewed": k in reviews} for k in sorted(three & (barred | dependent))]
    reviewed = [k for k in subclass if k in reviews]
    credited_reviewed = [k for k in reviewed if k not in barred and k not in dependent]
    sub_barred = [k for k in subclass if k in barred]
    sub_dependent = [k for k in subclass if k in dependent and k not in barred]
    items = [open_item(MISSING, **m) for m in missing]
    if credit is None:
        items.append(open_item(NO_CREDIT))
    else:
        items.extend(open_item(SHORTFALL, shortfall=s) for s in credit["shortfalls"])
    result = {
        "required": {g: {"count": len(m), "functions": m} for g, m in groups.items()},
        "missing_reviews": missing, "missing_review_count": len(missing),
        "three_classes_barred_or_dependent": listed,
        "subclass": subclass, "subclass_barred": sub_barred,
        "subclass_barred_dependent": sub_dependent,
        "subclass_reviewed": reviewed, "subclass_credited_reviewed": credited_reviewed,
        "subclass_figures": {"raw": len(subclass), "barred": len(sub_barred),
                             "barred_dependent": len(sub_dependent),
                             "neither": len(subclass) - len(sub_barred) - len(sub_dependent),
                             "reviewed": len(reviewed),
                             "credited_reviewed": len(credited_reviewed)},
        "r132_figure": len(r132),
        "credited_review_population": credit_eligible,
        "open_items": items, "open_item_count": len(items),
        "passed": not items, "check3_blocker": False,
        "check4_adoption_blocker": bool(items)}
    failures = own_check(result, barred, dependent)
    if failures:
        raise CheckStop("the result's own check fails: " + "; ".join(failures))
    return result


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha256_file(os.path.abspath(__file__)), "third_party_packages": {},
            "native_identities": {}, "external_executables": []}


def main(argv: Sequence[str] | None = None) -> int:
    """Check the inputs, form the result, write it; return the exit code."""
    parser = argparse.ArgumentParser()
    for name in ("--variants", "--barred"):
        parser.add_argument(name, nargs=2, required=True)
    for name in ("--reviews", "--credit"):
        parser.add_argument(name, nargs=2)
    parser.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger")
    args = parser.parse_args(argv)
    variants, variants_in = load_pinned("variant result", args.variants)
    if not isinstance(variants, dict) or variants.get("artifact") != "r119_variants" \
            or variants.get("mode") != "classify" or variants.get("stop") is not None:
        raise CheckStop("the variant input is no complete classify result of r119_variants.py")
    barred_file, barred_in = load_pinned("barred file", args.barred)
    named = (variants.get("inputs") or {}).get("barred") or {}
    if named.get("sha256") != barred_in["sha256"]:
        raise CheckStop("the barred file is not the one the variant result names")
    loaded = load_pinned("reviews list", args.reviews)
    reviews = set(loaded[0]) if loaded else set()
    credit_loaded = load_pinned("credit record", args.credit)
    if credit_loaded and not isinstance(credit_loaded[0].get("shortfalls"), list):
        raise CheckStop("the credit input holds no list of shortfalls")
    result = form_result(variants, set(barred_file["barred"]),
                         set(barred_file["barred_dependent"]), reviews,
                         credit_loaded[0] if credit_loaded else None)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    inputs = {"variants": variants_in, "barred": barred_in,
              "reviews": loaded[1] if loaded else None,
              "credit": credit_loaded[1] if credit_loaded else None}
    record = {"artifact": ARTIFACT, "utc": stamp, "inputs": inputs, **result,
              "outputs": [], "run_manifest": run_manifest()}
    path = os.path.join(args.out_dir, f"{ARTIFACT}_{stamp}.json")
    if os.path.exists(path):
        raise CheckStop(f"{path} exists")
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1)
    print(f"check HR: {'PASSED' if result['passed'] else 'FAILED'}; missing reviews "
          f"{result['missing_review_count']}; open items {result['open_item_count']}")
    print(path, sha256_file(path)[:8])
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
