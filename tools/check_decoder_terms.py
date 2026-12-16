"""READ_ONLY (opus-derived; claims audit fix (c)): searches the exe's bytes (case-insensitive) for source terms of
the six decoder names whose meaning has weak or no support (HISTORY.md line 1348, Ledger\\decoder_name_context_*):
identity_lists, box_lo/box_hi, end_flag, item_lists, quest_states. A hit is support for the term; a miss proves
nothing. Prints, per term, the number of occurrences. Usage: python -I check_decoder_terms.py OUT.json
"""
import hashlib
import json
import os
import sys

EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "TheSecretWorldDX11.exe")
TERMS = {
    "identity_lists": ["IdentityList"],
    "box_lo/box_hi": ["BoundingBox", "AABB", "BBox", "BoxMin", "BoxMax"],
    "end_flag": ["IsEnd", "EndFlag", "Finished"],
    "item_lists": ["ItemList", "RewardItems", "QuestItems"],
    "quest_states": ["QuestState", "QuestStatus"],
}


def main():
    data = open(EXE, "rb").read().lower()
    result = {"script": "tools/check_decoder_terms.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "exe_sha256_8": hashlib.sha256(open(EXE, "rb").read()).hexdigest()[:8],
              "terms": {name: {term: data.count(term.lower().encode()) for term in terms} for name, terms in TERMS.items()}}
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result["terms"]))
    print("sha256", hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
