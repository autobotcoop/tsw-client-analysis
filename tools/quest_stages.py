"""Group quest/conversation events from a timeline jsonl (tools/timeline.py --json) by the
user's capture markers (UDP 'WIRESHARK_MARKER_n' packets = quest stages).
Prints, per stage, the quest-related messages with decoded IDs and LDB text references.
Usage: python -I quest_stages.py <timeline.jsonl>
"""
import sys, os, json, re, struct, html

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LDB = {}
_ldb_path = os.path.join(PROJ, "protocol", "ldb", "ldb_en.tsv")
if os.path.exists(_ldb_path):
    for line in open(_ldb_path, encoding="utf-8"):
        c, i, t = line.rstrip("\n").split("\t", 2)
        LDB[(int(c), int(i))] = t
VERBOSE = "--text" in sys.argv

def resolve_refs(txt):
    """All <remoteformat|localized id=.. category=..> refs (after unescaping nested XML) -> English."""
    s = txt
    for _ in range(3):
        s = html.unescape(s)
    out = []
    for kind, ident, cat in re.findall(r'<(remoteformat|localized)\s+(?:id|token)="([^"]+)"\s+category="(\d+)"', s):
        t = LDB.get((int(cat), int(ident))) if ident.isdigit() else None
        out.append((cat, ident, t))
    return out

QUEST = re.compile(r"StartConversation|Knubot|SendConversationInfo|RM_GetQuest|Quest|Journal|FormatFeedback|"
                   r"StockPhrase|Stockphrase|Cinematic|ScryScript|ScryLua|PendingReward|Claim|TokenAmount|Mission")
REF = re.compile(r'<(remoteformat|localized)\s+(?:id|token)="([^"]+)"\s+category="(\d+)"')

def decode(desc, args):
    a = bytes.fromhex(args)
    body = a[16:] if desc.startswith("PassBlob") else a
    out = []
    if "QuestGoalIIR" in desc and len(body) >= 13:
        _, step, goal, cnt = struct.unpack_from(">BIII", body, 0)
        gt = LDB.get((50304, goal))
        out.append(f"step={step} goal={goal}" + (f' "{gt}"' if gt else "") + f" state={cnt}")
    if "RM_GetQuestFromQuestgiver" in desc and len(body) >= 4:
        out.append(f"quest={struct.unpack_from('>I', body, 0)[0]}")
    if "StartConversation" in desc and len(body) >= 8:
        out.append("npc=(%d,%#x)" % struct.unpack_from(">II", body, 0))
    txt = body.decode("utf-8", "replace")
    seen, texts = set(), []
    for cat, ident, t in resolve_refs(txt):
        if (cat, ident) in seen:
            continue
        seen.add((cat, ident))
        texts.append(f'"{t}"' if t else f"{cat}/{ident}")
    if texts:
        lim = None if VERBOSE else 4
        out.append(" | ".join(texts[:lim]) + ("" if lim is None or len(texts) <= lim else f" … (+{len(texts) - lim})"))
    return "; ".join(out)

events = [json.loads(l) for l in open(sys.argv[1])]
stage = "before MARKER_1"
print(f"== {stage}")
for e in events:
    if e["dir"] == "MARK":
        stage = e["desc"].replace("WIRESHARK_", "")
        print(f"\n== {stage} at {e['t']:.1f}s")
        continue
    if QUEST.search(e["desc"]):
        d = decode(e["desc"], e["args"])
        print(f"  {e['t']:7.1f}s {e['dir']} {e['desc'].split('  ')[0]}" + (f"  [{d}]" if d else ""))
