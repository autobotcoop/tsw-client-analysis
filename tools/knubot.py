"""Decode Knubot (NPC dialogue) PassBlobs from a timeline jsonl (tools/timeline.py --json).

KnubotAnswerListIIR body (after the 16-byte PassBlob header), observed:
  u8, u16, ID32 npc (u32 type, u32 instance), u32 count,
  count x (u16 BE length, UTF-8 XML <remoteformat id= category= ...><parameter value="7;<escaped xml>" name=".."/>...)
Each <remoteformat> is an LDB template; parameters are <localized id|token= category=>,
<stringentry string=..>, or nested <remoteformat>. Resolves text via protocol/ldb/ldb_en.tsv.
Usage: python -I knubot.py <timeline.jsonl> [--raw]
"""
import sys, os, json, re, struct, html
import xml.etree.ElementTree as ET

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LDB = {}
for line in open(os.path.join(PROJ, "protocol", "ldb", "ldb_en.tsv"), encoding="utf-8"):
    c, i, t = line.rstrip("\n").split("\t", 2)
    LDB[(int(c), int(i))] = t

def render(el, depth=0):
    """Render a remoteformat/localized/stringentry element to (text, params-dict)."""
    tag = el.tag
    if tag == "stringentry":
        return el.get("string", "")
    if tag == "localized":
        cat, ident = el.get("category"), el.get("id") or el.get("token")
        t = LDB.get((int(cat), int(ident))) if ident and ident.isdigit() and cat and cat.isdigit() else None
        return t if t is not None else f"{{{cat}:{ident}}}"
    if tag == "remoteformat":
        cat, ident = el.get("category"), el.get("id") or el.get("token")
        tmpl = LDB.get((int(cat), int(ident))) if ident and ident.isdigit() else None
        params = {}
        for p in el.findall("parameter"):
            v = p.get("value", "")
            kind, _, inner = v.partition(";")
            name = p.get("name", "").strip()
            if inner.startswith("<"):
                # nested elements are not self-closed ("<localized ... >"); close them for parsing
                fixed = re.sub(r"<(localized|stringentry)([^>]*?)\s*/?>", r"<\1\2/>", inner)
                try:
                    params[name] = render(ET.fromstring(fixed), depth + 1)
                except ET.ParseError:
                    params[name] = inner
            else:
                params[name] = inner
        if tmpl is None:
            # unresolved template (e.g. id 0); never print the player's own name/guild
            return f"{{{cat}:{ident}}} (template not in LDB)"
        # substitute %name / <name> style placeholders if present, else list params
        out = tmpl
        used = False
        for k, v in params.items():
            for ph in (f"%{k}%", f"<{k}>", f"{{{k}}}", f"%{k}"):
                if ph in out:
                    out = out.replace(ph, str(v)); used = True
        # Every Knubot line carries the same context parameters (player name/guild, pronoun
        # tokens a/p/t, npc name/guild). Hide the player's own values unless --params.
        PRIVATE = {"name", "guildname"}
        shown = {k: ("<player>" if k in PRIVATE and "--params" not in sys.argv else v) for k, v in params.items()}
        if used or not params or "--params" not in sys.argv:
            return out
        return f"{out}  ⟨{', '.join(f'{k}={v}' for k, v in shown.items())}⟩"
    return ET.tostring(el, encoding="unicode")[:80]

def parse_answer_list(body):
    i = 3
    ntype, ninst = struct.unpack_from(">II", body, i); i += 8
    count = struct.unpack_from(">I", body, i)[0]; i += 4
    answers = []
    for _ in range(count):
        ln = struct.unpack_from(">H", body, i)[0]; i += 2
        answers.append(body[i:i + ln].decode("utf-8", "replace")); i += ln
    return (ntype, ninst), answers, body[i:]

for line in open(sys.argv[1]):
    e = json.loads(line)
    if "Knubot" not in e["desc"]:
        continue
    a = bytes.fromhex(e["args"]); body = a[16:]
    print(f"{e['t']:7.1f}s {e['dir']} {e['desc'].split('  ')[0]}")
    if "KnubotAnswerListIIR" in e["desc"]:
        npc, answers, rest = parse_answer_list(body)
        print(f"   npc=({npc[0]},{npc[1]:#x}) answers={len(answers)} trailing={len(rest)}B")
        for n, xmls in enumerate(answers, 1):
            try:
                el = ET.fromstring(xmls)
                print(f"   [{n}] {render(el)}")
            except ET.ParseError as ex:
                print(f"   [{n}] (unparsed: {ex}) {xmls[:120]}")
            if "--raw" in sys.argv:
                print("       raw:", html.unescape(xmls)[:400])
