"""Show the quest and dialogue messages of a capture with their English text. READ_ONLY.

Takes the place of quest_stages.py (stages), knubot.py (answers) and quest_iir.py (quests)
for new work; those files stay unchanged. The bodies are read by tsw_decoders.py, so that
each layout stands in one place.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: the JSON lines of message_timeline.py --all --json, and protocol/ldb/ldb_en.tsv from
ldb_extract.py (without it the numbers are shown). Writes no file. The output holds game
text and can hold the player's name: keep it local.
stages   the quest messages between the markers the user sent while recording; a message
         shows at most four texts, with --text all of them.
answers  the dialogue messages, with each topic the character offers. --params adds the
         values the server sent for the text, --raw the message itself.
quests   every full quest update with its goals; --raw adds the numbers without a name.
A message that does not decode to its last byte is shown with the decoder's status.

Usage: python -I quest_report.py stages TIMELINE.jsonl [--text]
       python -I quest_report.py answers TIMELINE.jsonl [--params] [--raw]
       python -I quest_report.py quests TIMELINE.jsonl [--raw]
"""

from __future__ import annotations

import argparse
import functools
import html
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))

import tsw_decoders

TEXTS = Path(__file__).resolve().parent.parent / "protocol" / "ldb" / "ldb_en.tsv"
GOAL_TEXTS = 50304
BLOB_HEADER_SIZE = 16
TEXTS_SHOWN = 4
PAIR = struct.Struct(">II")
QUEST_GOAL = struct.Struct(">BIII")
QUEST_MESSAGES = re.compile(
    "StartConversation|Knubot|SendConversationInfo|RM_GetQuest|Quest|Journal|FormatFeedback|"
    "StockPhrase|Stockphrase|Cinematic|ScryScript|ScryLua|PendingReward|Claim|TokenAmount|"
    "Mission")
TEXT_REFERENCE = re.compile(
    r'<(?:remoteformat|localized)\s+(?:id|token)="([^"]+)"\s+category="(\d+)"')
GOAL_REFERENCE = re.compile(r'id="(\d+)"\s+category="(\d+)"')
OPEN_ELEMENT = re.compile(r"<(localized|stringentry)([^>]*?)\s*/?>")
# goal classes by the client's factory 0x73f350
GOAL_TYPES = {
    2: "EscortCharacter", 5: "CreateItem", 7: "TargetItem", 8: "FindCharacter",
    9: "LocateDistrict", 10: "PutItemOnItem", 12: "DestroyCharacter",
    19: "PutItemOnCharacter", 20: "GiveItemToCharacter", 21: "TalkToCharacter",
    22: "ExternalTrigger", 23: "GetItem", 24: "UseItem", 25: "DestroyDestructible",
    26: "InteractWithObject", 27: "SolveQuest"}


@functools.cache
def all_texts() -> dict[tuple[int, int], str]:
    """Return the English texts by category and id; none without the local table."""
    if not TEXTS.exists():
        print(f"no text table: {TEXTS}", file=sys.stderr)
        return {}
    texts = {}
    with TEXTS.open(encoding="utf-8", newline="\n") as handle:
        for line in handle:
            category, number, text = line.rstrip("\n").split("\t", 2)
            texts[int(category), int(number)] = text
    return texts


def find_text(category: str | None, number: str | None) -> str | None:
    """Return a text by the numbers of an XML reference, None when there is none."""
    if not (category and number and category.isdigit() and number.isdigit()):
        return None
    return all_texts().get((int(category), int(number)))


def read_events(path: Path) -> Iterator[dict]:
    """Yield the messages of a timeline."""
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            yield json.loads(line)


def headline(event: dict) -> str:
    """Return time, direction and name of a message."""
    return f"{event['t']:7.1f}s {event['dir']} {event['desc'].split('  ')[0]}"


def referenced_texts(body: bytes) -> list[str]:
    """Return the texts a message refers to, each once, in their order."""
    plain = body.decode("utf-8", "replace")
    for _ in range(3):  # parameters hold escaped XML in escaped XML
        plain = html.unescape(plain)
    found: dict[tuple[str, str], str] = {}
    for number, category in TEXT_REFERENCE.findall(plain):
        text = find_text(category, number)
        found.setdefault((category, number), f'"{text}"' if text else f"{category}/{number}")
    return list(found.values())


def describe_quest_message(event: dict, *, every_text: bool) -> str:
    """Return the known numbers and the texts of a quest message."""
    name, body = event["desc"], bytes.fromhex(event["args"])
    if name.startswith("PassBlob"):
        body = body[BLOB_HEADER_SIZE:]
    parts = []
    if "QuestGoalIIR" in name and len(body) >= QUEST_GOAL.size:
        _, step, goal, state = QUEST_GOAL.unpack_from(body)
        text = all_texts().get((GOAL_TEXTS, goal))
        parts.append(f"step={step} goal={goal}" + (f' "{text}"' if text else "")
                     + f" state={state}")
    if "RM_GetQuestFromQuestgiver" in name and len(body) >= 4:
        parts.append(f"quest={int.from_bytes(body[:4])}")
    if "StartConversation" in name and len(body) >= PAIR.size:
        kind, instance = PAIR.unpack_from(body)
        parts.append(f"npc=({kind},{instance:#x})")
    if texts := referenced_texts(body):
        shown = texts if every_text else texts[:TEXTS_SHOWN]
        more = len(texts) - len(shown)
        parts.append(" | ".join(shown) + (f" … (+{more})" if more else ""))
    return "; ".join(parts)


def show_stages(path: Path, *, every_text: bool) -> None:
    """Print the quest messages by the marker before them."""
    print("== before MARKER_1")
    for event in read_events(path):
        if event["dir"] == "MARK":
            print(f"\n== {event['desc'].replace('WIRESHARK_', '')} at {event['t']:.1f}s")
        elif QUEST_MESSAGES.search(event["desc"]):
            details = describe_quest_message(event, every_text=every_text)
            print(f"  {headline(event)}" + (f"  [{details}]" if details else ""))


def parameter_value(value: str, *, with_values: bool) -> str:
    """Return the text of a parameter: plain, or an element of its own."""
    inner = value.partition(";")[2]
    if not inner.startswith("<"):
        return inner
    try:  # the server does not close the inner elements
        return render(ET.fromstring(OPEN_ELEMENT.sub(r"<\1\2/>", inner)),
                      with_values=with_values)
    except ET.ParseError:
        return inner


def render(element: ET.Element, *, with_values: bool) -> str:
    """Return the English text of a text element of the server."""
    if element.tag == "stringentry":
        return element.get("string", "")
    if element.tag not in ("localized", "remoteformat"):
        return ET.tostring(element, encoding="unicode")[:80]
    category, number = element.get("category"), element.get("id") or element.get("token")
    text = find_text(category, number)
    if element.tag == "localized":
        return f"{{{category}:{number}}}" if text is None else text
    if text is None:
        return f"{{{category}:{number}}} (template not in LDB)"
    values = {item.get("name", "").strip(): parameter_value(item.get("value", ""),
                                                            with_values=with_values)
              for item in element.findall("parameter")}
    used = False
    for name, value in values.items():
        for place in (f"%{name}%", f"<{name}>", f"{{{name}}}", f"%{name}"):
            if place in text:
                text = text.replace(place, value)
                used = True
    if used or not values or not with_values:
        return text
    return f"{text}  ⟨{', '.join(f'{name}={value}' for name, value in values.items())}⟩"


def show_answers(path: Path, *, with_values: bool, raw: bool) -> None:
    """Print the dialogue messages and the topics of each answer list."""
    for event in read_events(path):
        if "Knubot" not in event["desc"]:
            continue
        print(headline(event))
        if "KnubotAnswerListIIR" not in event["desc"]:
            continue
        _, fields, status = tsw_decoders.decode_passblob(bytes.fromhex(event["args"]))
        if status != "exact":
            print(f"   not read: {status} {(fields or {}).get('error', '')}")
            continue
        kind, instance = fields["npc"]
        print(f"   npc=({kind},{instance:#x}) answers={len(fields['answers'])} trailing=0B")
        for number, answer in enumerate(fields["answers"], 1):
            try:
                print(f"   [{number}] "
                      f"{render(ET.fromstring(answer), with_values=with_values)}")
            except ET.ParseError as error:
                print(f"   [{number}] (unparsed: {error}) {answer[:120]}")
            if raw:
                print("       raw:", html.unescape(answer)[:400])


def goal_text(reference: str) -> str:
    """Return the numbers and the text of a goal's text reference."""
    match = GOAL_REFERENCE.search(html.unescape(reference))
    if not match:
        return reference[:60]
    number, category = match.groups()
    text = find_text(category, number)
    return f"{category}/{number}" + ("" if text is None else f' "{text}"')


def show_quests(path: Path, *, raw: bool) -> None:
    """Print every full quest update."""
    for event in read_events(path):
        if "PassBlob QuestFullUpdateIIR" not in event["desc"]:
            continue
        _, quest, status = tsw_decoders.decode_passblob(bytes.fromhex(event["args"]))
        start = f"{event['t']:7.1f}s"
        if status != "exact":
            print(f"{start} not read: {status} {(quest or {}).get('error', '')}")
            continue
        versions = {quest["iir_version"], quest["quest_version"],
                    *(goal["version"] for goal in quest["goals"])}
        if versions != {1}:
            print(f"{start} not read: a version other than 1 in {sorted(versions)}")
            continue
        head, texts = quest["head"], all_texts()
        region, above = quest["region"], quest["superregion"]
        print(f"{start} quest main={head[6]} tier={head[7]}  "
              f"region={region} {texts.get(region)!r} super={above} {texts.get(above)!r}  "
              f"lists={tuple(len(items) for items in quest['item_lists'])} "
              f"goals={len(quest['goals'])}  [EXACT]")
        for goal in quest["goals"]:
            kind = GOAL_TYPES.get(goal["type"], goal["type"])
            print(f"     goal {goal['goal']:6} {kind:<18} {goal_text(goal['text'])}")
            print(f"            desc {goal_text(goal['target'])}  floats={goal['marker']}  "
                  f"flags={goal['flags']}")
        if raw:
            print("     head", head, "misc", (*quest["misc"], *quest["misc2"]))


def main() -> int:
    """Print the chosen report."""
    parser = argparse.ArgumentParser(description="Show quest and dialogue messages.")
    reports = parser.add_subparsers(dest="report", required=True)
    stages = reports.add_parser("stages", help="quest messages between the markers")
    stages.add_argument("--text", action="store_true", help="every text of a message")
    answers = reports.add_parser("answers", help="dialogue topics")
    answers.add_argument("--params", action="store_true", help="the values sent for a text")
    quests = reports.add_parser("quests", help="full quest updates")
    for part in (answers, quests):
        part.add_argument("--raw", action="store_true")
    for part in (stages, answers, quests):
        part.add_argument("timeline", type=Path)
    options = parser.parse_args()
    if options.report == "stages":
        show_stages(options.timeline, every_text=options.text)
    elif options.report == "answers":
        show_answers(options.timeline, with_values=options.params, raw=options.raw)
    else:
        show_quests(options.timeline, raw=options.raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
