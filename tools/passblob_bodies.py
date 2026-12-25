"""Decode the bodies of the client's PassBlob messages. READ_ONLY.

Takes the place of tsw_decoders.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

decode_passblob(arguments) returns the head, the fields and the result. The arguments are
u32 length, u32 opcode, u32 target type, u32 target instance, u8 flag, body. Results:
  exact      every byte of the body is read
  mismatch   bytes are left over
  error      the body does not have the form of its layout
  unhandled  no layout for this class, or for this form of it
Each layout comes from the client's own reader (ReadSubClass); its address stands beside it.
The notation of the layouts is explained in passblob_reader.py. Where the client has no name
for a field, the field is named by its offset in the object (u48, b4c) or by its place.
An exact message that holds numbers of an interface enum has their names in enum_names, by
field or stat; the numbers stay as they are.
Inputs: those of passblob_reader.py and protocol/passblob_names.json, bcc_commands.json,
gameaction_schemas.json, token_names.json, enum_fields.json, ui_enums.json, all read at first
use. No command line.
No SOP evidence.
"""

from __future__ import annotations

import functools
import json
import struct
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.append(str(Path(__file__).resolve().parent))

import passblob_reader as reader

Fields = dict[str, Any]
Body = reader.BodyReader
HEADER = struct.Struct(">4I")
FLAG_PLACE = HEADER.size

# Classes whose body is one fixed layout, with the address of the client's reader.
LAYOUTS = {
    "n3ToClientQuitIIR_t": "playfield:u32",  # 0x535a30; the target leaves the view
    "n3ToClientFadeIIR_t": "instance:u32",  # 0x537c50
    "LootSpecialLootUpdateIIR_c": "entries:(u32,u32,u32)#",  # 0x638c50
    "SetMorphValueIIR_c": "name:text u48:u32 b4c:bool u50:u32",  # 0x63f880
    "LookAtIIR_t": "target:pair u3:u32 u4:u32",  # 0x63be60
    "ThreatLevelIIR_c": "level:u32 flag:bool",  # 0x63b610
    "HateListUpdateIIR": "flag:bool char:pair value:u32",  # 0x63b7c0
    "GroundEffectIIR_t": "values:u32*4",  # 0x633ab0
    "SetPosIIR_c": "pos:vec3 rot:quat flag:bool",  # 0x8143a0
    "StopIIR_c": "pos:vec3 rot:quat",  # 0x814e00
    "AddToGroupIIR_c": "id_2c:pair id_34:pair",  # 0x63a9c0
    "RemoveFromGroupIIR_c": "id_2c:pair",  # 0x63ac10
    "GuildUpdateIIR_c": "b2c:u8 text_30:text",  # 0x49b350
    "LockedToChangedIIR_t": "char:pair",  # 0x63ac10, shared by these three
    "NewAllowedLooterIIR_c": "char:pair",
    "NewCurrentLooterIIR_c": "char:pair",
    "RegenIIR": "value:u32",  # 0x6329e0
    "LootRemoveItemsIIR_c": "u:u32 items:u32~",  # 0x638f70
    "FormatFeedbackIIR_t": "u:u32*3 text:text tail:u32",  # 0x5b6a90; a remoteformat text
    "GameTimeIIR_t": "values:u32*5",  # 0x52d440
    "CharacterActionIIR_t": "values:u32*8",  # 0x63af00
    "AutoToggleCombatIIR_c": "value:u8",  # 0xf30b80
    "QuestCooldownIIR": "u:u32 quests:u32~ time:u32 flag:bool",  # 0x73aed0
    # 0x640590
    "EffectPackageIIR": "target:pair effect:u32 str1:text str2:text value:f32 flag:bool",
    "ScryLuaIIR": "lua:text vars:(text,text)#",  # 0x79c090; Lua source
    "CharInPlayIIR_t": "",  # 0x614e20; no body
    "QuestRewardSelectionIIR_c": "slot:u32 choice:u32",  # 0x7144c0
    "KnubotAnswerListIIR": "u16:u16 npc:pair answers:text#",  # 0x791ee0
    "SetNameIIR_t": "u48:u32 b4c:bool b4d:bool name:text",  # 0x63eeb0
    # 0x52e7b0. +0x2c stays raw (user, 2026-11-10): every captured one parses as
    # PlayfieldProxyData, but no client code reads the field (apply 0x52e890).
    "IntendedTeleportIIR_c": "proto_2c:short_hex b38:bool b39:bool",
}

# Classes that begin like SimpleDynelFullUpdateIIR_c, and what follows.
DYNELS = {
    "SimpleDynelFullUpdateIIR_c": "",  # 0x636e00
    "TombStoneFullUpdateIIR_c": "u17c:u32 u180:u32 u184:u32",  # 0x638560
    "DestructibleFullUpdateIIR_c": "destructible:u32*5",  # 0x6379b0
    "ClimbingDynelFullUpdateIIR_c": "climb:u32",  # 0x6371a0
    "LootBagFullUpdateIIR_c": "loot_proto:hex",  # 0x6381c0
}

ITEM_RECORD = "words:u32*5 keys:key*3"  # 0x539f00: templates, level, hash
TELEPORT_WORDS = " ".join(f"u{offset:x}:u32" for offset in range(0x2C, 0x48, 4))

DECODERS: dict[str, Callable[[Body], Fields]] = {}


def decoder(*names: str) -> Callable[[Callable[[Body], Fields]], Callable[[Body], Fields]]:
    """Enter a function as the decoder of these classes."""
    def enter(function: Callable[[Body], Fields]) -> Callable[[Body], Fields]:
        DECODERS.update(dict.fromkeys(names, function))
        return function
    return enter


@functools.cache
def protocol_table(name: str) -> dict[str, Any]:
    """Return a JSON table of the protocol folder."""
    return json.loads((reader.PROTOCOL / name).read_text(encoding="utf-8"))


def item_record(body: Body) -> Fields:
    """Read the client's item record."""
    return body.fields(ITEM_RECORD)


# ---- stats, buffs, movement ----------------------------------------------------------------
@decoder("StatIIR_t")  # 0x7144c0
def read_stat(body: Body) -> Fields:
    """Read one stat of a character."""
    found = body.fields("stat:u32 value:i32")
    return found | {"stat_names": reader.stat_names([found["stat"]])}


@decoder("FloatStatIIR")  # 0x4a07f0; apply 0x714800 gives both to a stat setter
def read_float_stat(body: Body) -> Fields:
    """Read one stat with a fraction."""
    found = body.fields("stat:u32 value:f32")
    return found | {"stat_names": reader.stat_names([found["stat"]])}


@decoder("StatUpdateIIR_c")  # 0x634980
def read_stat_update(body: Body) -> Fields:
    """Read three lists of stats: numbers, numbers, texts."""
    found = body.fields("stats:(u32,i32)# list2:(u32,u32)# strings:(u32,text)#")
    found["stat_names"] = reader.stat_names(*(
        [stat for stat, _ in pairs] for pairs in found.values()))
    return found


@decoder("MagicBuffIIR_c")  # 0x636120, block 0x6f2bc0
def read_buff(body: Body) -> Fields:
    """Read a buff that is added (mode 0), removed (1) or updated (2).

    The names come from the client: 0x636450 logs BuffTemplate, CasterID, CastingLevel,
    Counter, CounterType and CounterTimeLeft; remaining_time is the "remaining time" argument
    of CoreMagicHolder::UpdateBuff (0x67c080). flag1, flag2, block and time go into
    ActivateBuff (0x67b570) without names.
    """
    found = body.fields("spell:u32 mode:u8 caster:pair")
    found |= body.fields({
        0: "counter:u32 counter_type:u32 remaining_time:u32 flag1:bool flag2:bool "
           "block:u32*7 casting_level:u32 time:u64",
        1: "flag:bool",
        2: "counter:u32 counter_type:u32 remaining_time:u32 casting_level:u32 "
           "counter_time_left:u32"}.get(found["mode"], ""))
    found["spell_name"] = reader.text_name(reader.ABILITY, found["spell"])
    return found


@decoder("CharDCMoveIIR_t")  # 0x63e470 -> 0x63e530; mode 1 reads one more at 0x500860
def read_character_move(body: Body) -> Fields:
    """Read a character's movement; a set flag says that a vector is left out."""
    found = body.fields("flags:u8 pos:vec3")
    flags = found["flags"]
    found |= body.fields("a1:f32" if flags & 0x10 else "vec_a:vec3")
    found |= body.fields("f6:f32 mode:u8")
    if found["mode"] < 8:
        if not flags & 0x04:
            found |= body.fields("vec_b:vec3")
        if not flags & 0x08:
            found |= body.fields("vec_c:vec3 c_flag:bool")
        found |= body.fields("f11:f32")
        if found["mode"] == 1:
            found |= body.fields("u16:u16")
    if not flags & 0x02:
        found |= body.fields("vec_d:vec3")
    return found | body.fields("f14:f32 b1:bool b2:bool b3:bool")


# ---- MoveTaskIIR_c (NPC movement): 0x814a50, tasks from the factory 0x81a790 ----------------
MOVE_TASKS = ("Wait", "Path", "Rotate", "Jump", "List", "Ballistic", "Animated", "Formation",
              "Track", "Link", "SetPos", "GroundAlign", "ParameterizedBallistic", "KnockUp",
              "ActiveDodge")
MOVE_LAYOUTS = {
    "Rotate": "vec:vec3 quat:quat b1:bool b2:bool",  # 0x81af40
    "Jump": "jump:u8",  # 0x81e1a0
    "Animated": "animation:text",  # 0x81e7b0
    "GroundAlign": "align:u8",  # 0x81f340
    "Formation": "id_04:pair offset:vec3 u18:u32",  # 0x81eed0; its log says "offset"
    "Track": "target:pair b1:bool u1:u32 u2:u32 b2:bool",  # 0x81d180
    "SetPos": "pos:vec3 rot:quat",  # 0x81dff0
}
AFTER_WAIT = {
    "Wait": "",
    "Ballistic": "ballistic:u32*10 b:bool",  # 0x81d3c0
    # 0xf3e720
    "ParameterizedBallistic": "ballistic:u32*10 b:bool p8:u8 p1:u32 p2:u32 pb1:bool pb2:bool",
    "KnockUp": "knockup:u32*7 b:bool",  # 0xf3eeb0
}


def read_wait(body: Body) -> Fields:
    """Read the part that begins a task with a waiting time (0x81cad0)."""
    found = body.fields("wait_flags:u8")
    if not found["wait_flags"] & 1:
        found |= body.fields("duration:f32 remaining:f32")
    return found


def read_path(body: Body) -> Fields:
    """Read a path (0x81c040, its end 0x817760)."""
    found = read_wait(body) | body.fields("path_flags:u16")
    if found["path_flags"] & 0x10:
        found |= body.fields("p10:u32")
    if found["path_flags"] & 0x20:
        found |= body.fields("p20:u32")
    found |= body.fields("ref:(u16,u16)" if found["path_flags"] & 1 else "points:vec3#")
    return found | body.fields("t_b:bool t_u1:u32 t_c:u8 t_u2:u32 t_u3:u32")


def read_move_task(body: Body) -> Fields:
    """Read one task; a List holds further tasks."""
    number = body.one("u8")
    name = MOVE_TASKS[number] if number < len(MOVE_TASKS) else None
    found: Fields = {"type": number if name is None else name}
    if name in MOVE_LAYOUTS:
        found |= body.fields(MOVE_LAYOUTS[name])
    elif name in AFTER_WAIT:
        found |= read_wait(body) | body.fields(AFTER_WAIT[name])
    elif name in ("Path", "ActiveDodge"):
        found |= read_path(body)
        if name == "ActiveDodge":  # 0x81de50
            found |= body.fields("dodge:u32")
    elif name == "List":  # 0x818ca0
        found |= read_wait(body) | body.fields("current:u8")
        found["tasks"] = [read_move_task(body) for _ in range(body.one("u8"))]
    else:
        raise reader.UnhandledBody(f"move task type {number} ({name})")
    return found


@decoder("MoveTaskIIR_c")
def read_npc_move(body: Body) -> Fields:
    """Read the movement of an NPC."""
    return body.fields("flag:bool pos:vec3") | {"task": read_move_task(body)}


# ---- BehaviorControlCenterIIR_c (abilities and commands): 0x540a00, classes 0x663a00 --------
PHASES_WITHOUT_COMMAND = {6, 8, 9, 13, 17}
PHASES_WITH_NUMBER = {11, 12}
PHASES_WITH_COMMAND = {2, 3, 4, 5, 7, 10, 14, 15, 16, 18, 19}
COMMANDS = {
    1: "values:u32*5",  # TransitionCommand_c 0x6a9a20
    18: "dynel:pair u:u32",  # UseDynelCommand 0x6af350
    22: "u:u32",  # UseCharacterCommand_c 0x69d3a0
    29: "b131:bool b130:bool u12c:u32 text:text u134:u32",  # PlayAnimationCommand_c 0x6a8ac0
    36: "pos:vec3 dynel:pair",  # ClimbingCommand_c 0x6a73a0
    37: "u108:u32 u128:u32",  # ReviveCommand_c 0x6b02c0
    # ObjectInteractionCommand 0x6a84a0; its optional u32 at +0x168 has not been seen
    42: "u1:u32 animation:text u2:u32 duration:f32 u3:u32 text:text u4:u32",
    48: "u:u32 b:u8",  # CycleToNextWeaponCommand 0x9dd6a0
    50: "id_108:pair",  # FastTravelCommand 0x9d08c0
    # Read by the empty stub 0x11d1ec0
    **dict.fromkeys((2, 5, 7, 11, 12, 21, 31, 38, 41, 46), ""),
}


def read_magic_command(body: Body) -> Fields:
    """Read MagicCommand_c (0x9d2e40)."""
    found = body.fields("spell:u64")
    if body.one("u8") != 1:
        found |= body.fields("target_pos:vec3")
    found |= body.fields("u18c:u32 u188:u32 ud8:u32 b160:bool b214:bool b215:bool b216:bool "
                         "u26c:u32 u270:u32 u274:u32")
    if body.one("u32") == 1:
        found |= body.fields("extra:u32*7")
    return found


def read_equip_command(body: Body) -> Fields:
    """Read EquipItemCommand_c (0x6c0d00)."""
    found = body.fields("id_110:pair u118:u32 id_11c:pair u124:u32 id_128:pair u130:u32")
    if body.one("u8"):
        found["item"] = item_record(body)
        found |= body.fields("u178:u32")
    return found | body.fields("b174:bool u17c:u32 b180:bool")


def read_use_item_command(body: Body) -> Fields:
    """Read UseItemCommand_c (0x6aea60)."""
    found = body.fields("id_108:pair u110:u32")
    if body.one("u8"):
        found["item"] = item_record(body)
    return found


COMMAND_READERS = {4: read_magic_command, 9: read_equip_command, 14: read_use_item_command}


@decoder("BehaviorControlCenterIIR_c")
def read_behavior(body: Body) -> Fields:
    """Read the phase of a command, and the command."""
    found = body.fields("phase:u8")
    phase = found["phase"]
    if phase in PHASES_WITHOUT_COMMAND:
        return found
    if phase in PHASES_WITH_NUMBER:
        return found | body.fields("u:u32")
    if phase not in PHASES_WITH_COMMAND:
        raise reader.UnhandledBody(f"phase {phase}")
    if phase == 14:
        found |= body.fields("u:u32")
    found |= body.fields("command_id:u32")
    number = found["command_id"]
    if number == 0:
        return found
    entry = protocol_table("bcc_commands.json").get(str(number))
    found["command"] = entry["name"] if entry else f"?{number}"
    found["message"] = reader.message_fields(
        reader.parse_message("CommandMessage", body.blob()))
    if number in COMMAND_READERS:
        return found | COMMAND_READERS[number](body)
    if number not in COMMANDS:
        raise reader.UnhandledBody(f"command class {number} ({found['command']})")
    return found | body.fields(COMMANDS[number])


# ---- SimpleCharFullUpdateIIR_t (a character comes into view): 0x9a9d50, its end 0xf1ab60 ----
# Field and stat belong together by the apply method 0x9a9950; see PASSBLOB.md, "Spawn field
# meanings".
SPAWN_HEAD = ("ActiveWeapon", "Demeanor", "EncounterType", "Band", "CharVisualRadius")
SPAWN_STATS = (
    "CurrentBlueShield", "CurrentPinkShield", "CurrentRedShield", "AbsoluteBlueShield",
    "AbsolutePinkShield", "AbsoluteRedShield", "PercentBlueShield", "PercentPinkShield",
    "PercentRedShield", "PlayerAegisShieldType", "PlayerAegisShieldStrength",
    "PlayerAegisShieldHeal", "PlayerAegisShieldStrengthMax", "IsANightmareMob",
    "ColorCodedDamageType", "AegisPowerRank")
GRADES = {0: "Normal", 1: "Swarm", 2: "Elite"}  # e_GradeType, the UI's own constants
WEAPON_SLOTS = {6: "First_WeaponSlot", 8: "Second_WeaponSlot", 20: "Aux_WeaponSlot",
                21: "Fourth_WeaponSlot"}


def spawn_names(found: Fields) -> Fields:
    """Return the fields of a spawn under the names of their stats."""
    grade, rank, title = found["head2"]
    zebra, blood = found["tail_a"]
    return {
        **dict(zip(SPAWN_HEAD, found["head"], strict=True)),
        "ActiveWeaponSlot": WEAPON_SLOTS.get(found["head"][0]),
        "SpawnAnimationOverride": found["spawn_animation"],
        "GradeType": grade, "GradeTypeName": GRADES.get(grade),
        "RankTag": rank, "SelectedTag": title, "DisableTargetDecal": found["flag1"],
        **dict(zip(SPAWN_STATS, found["stats"], strict=True)),
        "ZebraFactor": zebra, "BloodParticle": blood - (blood >> 31 << 32)}


@decoder("SimpleCharFullUpdateIIR_t")
def read_character(body: Body) -> Fields:
    """Read a character that comes into view."""
    found = body.fields("transform_proto:hex")
    if (number := body.one("u8")) != 2:
        raise reader.BodyError(f"version {number}")
    found |= body.fields(
        "b1:u8 head:u32*5 spawn_animation:text head2:u32*3 flag1:bool list1:u32# "
        "stats:u32*16 flag2:bool tail_a:pair")
    found["named"] = spawn_names(found)
    # Lore nodes: the society rank and the chosen title of the local player
    if lore := reader.text_names(reader.LORE, found["head2"][1:]):
        found["lore_names"] = lore
    if (number := body.one("u8")) != 0x61:
        raise reader.BodyError(f"tail version {number:#x}")
    found |= body.fields("t_u32:u32 t_proto:hex t_list:u32# t_blob:hex")
    # 0xf1b1d0, 0xf1b640. That an entry holds 12 words fits every size seen; its reader
    # 0x67b460 has conditions that are not read yet.
    found["items"] = [body.fields("key:u32 entries:(u32,u32*12)~")
                      for _ in range(body.encoded_count("items"))]
    found |= body.fields("entries:(u32,u32,u32,text)# list_632d30:(u32,u8)~")  # 0x8e6510
    if found["list_632d30"]:  # the local player's feats
        found["feat_names"] = reader.text_names(
            reader.FEAT, [feat for feat, _ in found["list_632d30"]])
    return found | body.fields(
        "list_f1b340:(u32*3,u8)~ pairs1:pair# pairs2:pair# pairs_494400:pair~ "
        "pairs_f1b3d0:pair~")


# ---- objects that come into view -----------------------------------------------------------
def read_dynel(after: str) -> Callable[[Body], Fields]:
    """Return the decoder of an object class; after is the layout behind the common part."""
    def read(body: Body) -> Fields:
        # transform_proto is read before the class's own reader, by code not yet traced; the
        # exact results show its frame. Then 0x899a50 and the record 0x68d680.
        found = body.fields("transform_proto:hex info_proto:hex u1:u32 rdb_type:u32 "
                            "text_08:text text_24:text")
        found["records"] = [body.value("u32*6") for _ in range(body.one("i32"))]
        # box_lo and box_hi: names unverified (claims audit, HISTORY.md line 1352)
        return found | body.fields(
            f"box_lo:vec3 box_hi:vec3 uc0:u32 uc4:u32 b:u8 {after}")
    return read


@decoder("SimpleDynelVisualChangeIIR_c")  # 0x639cb0
def read_visual_change(body: Body) -> Fields:
    """Read a change of looks; its type gives the layout."""
    found = body.fields("type:u32")
    layouts = {
        **dict.fromkeys((0, 1, 7, 8), "str:text"),
        **dict.fromkeys((4, 6, 9, 10, 11), "value:u32"),
        **dict.fromkeys((2, 3), "values:u32*3 vec:vec3"),  # 0x477390
        5: "values:(u32,u32)",
        12: "floats:f32*12"}  # 0x882810
    if found["type"] not in layouts:
        raise reader.UnhandledBody(f"visual change type {found['type']}")
    return found | body.fields(layouts[found["type"]])


@decoder("UpdateSimpleDynelIIR_c")  # 0x6374a0
def read_dynel_update(body: Body) -> Fields:
    """Read seven flags; other kinds are not read yet."""
    found = body.fields("kind:u32")
    if found["kind"]:
        raise reader.UnhandledBody(f"UpdateSimpleDynel kind {found['kind']}")
    return found | body.fields("flags:bool*7")


@decoder("PetIIR_c")  # 0x63b3a0
def read_pet(body: Body) -> Fields:
    """Read a pet message; the last three fields stand in the order of the client."""
    found = body.fields("mode_2c:u32")
    if found["mode_2c"] in (0, 1):
        found |= body.fields("id_30:pair")
    if found["mode_2c"] == 0:
        found |= body.fields("u38:u32 u40:u32 u3c:u32")
    return found


# ---- fighting ------------------------------------------------------------------------------
@decoder("AreaFormulaIIR_t")  # 0x6331a0, lists 0x495d60 and 0x633730
def read_area_formula(body: Body) -> Fields:
    """Read an ability that acts on an area."""
    found = body.fields("targets:pair~ formula:u32 points:vec3~ u:u32")
    return found | {"spell_name": reader.text_name(reader.ABILITY, found["formula"])}


@decoder("ChainSpellIIR_t")  # 0x633f20
def read_chain_spell(body: Body) -> Fields:
    """Read an ability that goes from target to target."""
    found = body.fields("caster:pair target:pair spell:u32 block:u32*7 u:u32 flag:bool")
    return found | {"spell_name": reader.text_name(reader.ABILITY, found["spell"])}


@decoder("CombatLogIIR")  # 0xf33360
def read_combat_log(body: Body) -> Fields:
    """Read combat log entries; the second word of one is an ability."""
    found: Fields = {"entries": [body.value("u32*5") for _ in range(body.one("u32"))]}
    found |= body.fields("tail:u32*3")
    found["spell_names"] = reader.text_names(
        reader.ABILITY, [entry[1] for entry in found["entries"]])
    return found


@decoder("SpellBookIIR_t")  # 0x6309d0 -> 0x622720
def read_spellbook(body: Body) -> Fields:
    """Read the abilities a character has learned."""
    found = body.fields("spellbook:(u32,u32,u32)~")
    return found | {"names": {"spellbook": reader.text_names(
        reader.ABILITY, [entry[0] for entry in found["spellbook"]])}}


# ---- rewards and claims --------------------------------------------------------------------
@decoder("CorePendingRewardIIR")  # 0x6402a0
def read_pending_reward(body: Body) -> Fields:
    """Read the waiting rewards; mode 7 is the client's request."""
    found = body.fields("mode:u8")
    if found["mode"] == 7:
        return found
    found |= body.fields("count:u32")
    if found["count"]:
        raise reader.UnhandledBody(f"reward list with {found['count']} items")
    return found


def read_claim(body: Body) -> Fields:
    """Read an item that can be claimed (0x6b4bd0)."""
    return (body.fields("id:u32") | {"item": item_record(body)}
            | body.fields("a:u32*4 time:u64 b:u32*2 text:text"))


@decoder("CoreClaimIIR")  # 0x63fca0
def read_claims(body: Body) -> Fields:
    """Read a claim message; its mode gives the layout."""
    found = body.fields("mode:u8")
    claims = []
    if found["mode"] in (1, 8):
        claims = found["items"] = [read_claim(body) for _ in range(body.one("u32"))]
    elif found["mode"] in (2, 3):
        found |= body.fields("value:u32")
    elif found["mode"] == 5:
        found["item"] = read_claim(body)
        claims = [found["item"]]
    if claims:
        found["item_names"] = reader.text_names(
            reader.ITEM, [claim["item"]["words"][0] for claim in claims])
    return found


# ---- GameActionListIIR_t: 0x6e49d0 -> 0x6e8900 -> 0x6f4890 ----------------------------------
def read_game_action(body: Body) -> Fields:
    """Read one action; the stats of its type are in gameaction_schemas.json."""
    found = body.fields("type:u32 u:u32")
    if (number := body.one("u32")) != 4:
        raise reader.BodyError(f"GameActionData version {number}")
    found["entries"] = [body.value("u32*3") for _ in range(body.one("u32"))]
    found |= body.fields("fixed:u32*4")  # stats 0x2d5, 0x2d6, 0x2f2, 0x2f5
    schema = protocol_table("gameaction_schemas.json").get(str(found["type"]))
    if schema is None:
        raise reader.UnhandledBody(f"game action type {found['type']:#x} has no schema")
    found["stats"] = [(stat["kind"], body.one("text" if stat["string"] else "u32"))
                      for stat in schema]
    return found


@decoder("GameActionListIIR_t")
def read_game_actions(body: Body) -> Fields:
    """Read a list of actions."""
    actions = [read_game_action(body) for _ in range(body.encoded_count("actions"))]
    return {"actions": actions} | body.fields("flag:bool u:u32")


# ---- Knubot (dialogue) ---------------------------------------------------------------------
@decoder("KnubotOpenChatWindowIIR", "KnubotCloseChatWindowIIR")  # 0x793170, 0x7935a0
def read_dialogue_window(body: Body) -> Fields:
    """Read the NPC of a dialogue window; with bytes after it the message is not handled."""
    found = body.fields("u16:u16 npc:pair")
    if rest := body.rest():
        raise reader.UnhandledBody(f"{len(rest)} bytes after the NPC have no layout")
    return found


def read_dialogue_base(body: Body) -> Fields:
    """Read KnubotBaseIIR_c (0x794c80)."""
    found = body.fields("version:u16")
    if found["version"] != 1:
        raise reader.BodyError(f"KnubotBaseIIR_c version {found['version']}, not 1")
    return found | body.fields("npc:pair")


@decoder("KnubotAnswerIIR")  # reader 0x793a70, writer 0x793aa0; client to server
def read_dialogue_answer(body: Body) -> Fields:
    """Read the answer the player chose."""
    return read_dialogue_base(body) | body.fields("answer:u32")


@decoder("KnubotAppendTextIIR")  # reader 0x792a90, writer 0x792bc0
def read_dialogue_text(body: Body) -> Fields:
    """Read a text an NPC says; the layout is the writer's."""
    return read_dialogue_base(body) | body.fields(
        "text_type:u32 text:text flag:bool values:u32*4")


# ---- quests --------------------------------------------------------------------------------
@decoder("QuestGoalIIR")  # 0x7397d0; tier is a task
def read_quest_goal(body: Body) -> Fields:
    """Read the state of a quest goal."""
    found = body.fields("tier:u32 goal:u32 state:u32 u4:u32 u5:u32")
    return found | {"task_name": reader.text_name(reader.TASK, found["tier"]),
                    "goal_text": reader.text_name(reader.GOAL, found["goal"])}


@decoder("QuestIIR_c")  # 0x63c1f0; the third value is a task
def read_quest(body: Body) -> Fields:
    """Read four numbers of a quest."""
    found = body.fields("values:u32*4")
    return found | {"task_name": reader.text_name(reader.TASK, found["values"][2])}


@decoder("MainQuestUpdateIIR_c")  # 0x738440 -> 0x739180; tier is a task
def read_main_quest(body: Body) -> Fields:
    """Read the state of the main quest."""
    found = body.fields("mode:u32 quest:u32 tier:u32 entries:(u32,u8)~ text:text tail:u32*3")
    return found | {"quest_name": reader.text_name(reader.QUEST, found["quest"]),
                    "task_name": reader.text_name(reader.TASK, found["tier"])}


def read_goal_record(body: Body) -> Fields:
    """Read a goal of a quest record; the second word of head is a task, the third a goal."""
    start = body.fields("version:u32 type:u32 head:u32*7 pairs:pair*3")
    marker = [round(number, 2) for number in struct.unpack(">6f", body.take(24))]
    _, tier, goal, *_ = start["head"]
    return {"version": start["version"], "type": start["type"], "tier": tier, "goal": goal,
            "head": start["head"], "pairs": start["pairs"], "marker": marker,
            **body.fields("flags:bool*3 text:text target:text tail:u32*3"),
            "task_name": reader.text_name(reader.TASK, tier),
            "goal_text": reader.text_name(reader.GOAL, goal)}


def read_quest_items(body: Body) -> list[Fields]:
    """Read one item list of a quest record."""
    return [body.fields("owner:u32 tier:u32 item:pair key:key item2:pair key2:key x:u32 y:u32")
            for _ in range(body.one("u32"))]


def read_quest_record(body: Body) -> Fields:
    """Read a quest (Quest::Read, 0x73c830)."""
    found = body.fields("quest_version:u32 head:u32*8 region:pair superregion:pair "
                        "misc:(u32,u32,u64,u32)")
    lists = [read_quest_items(body), read_quest_items(body)]
    found |= body.fields("misc2:(u32,u64)")
    lists += [read_quest_items(body), read_quest_items(body)]
    # The name is partly supported, the role of each list unverified (claims audit,
    # HISTORY.md line 1352).
    found["item_lists"] = lists
    found["goals"] = [read_goal_record(body) for _ in range(body.one("u32"))]
    found["quest_name"] = reader.text_name(reader.QUEST, found["head"][6])
    found["task_names"] = reader.text_names(reader.TASK, (found["head"][0], found["head"][7]))
    return found


@decoder("QuestFullUpdateIIR")  # 0x737f30
def read_full_quest(body: Body) -> Fields:
    """Read a whole quest."""
    found = body.fields("iir_version:u32 owner:u32") | read_quest_record(body)
    # end_flag: name unverified (claims audit, HISTORY.md line 1352)
    return found | body.fields("end_flag:bool")


# ---- inventory, teleport, playfield --------------------------------------------------------
@decoder("BankIIR_t", "UpdateInventoryIIR_t")
def read_inventory(body: Body) -> Fields:
    """Read a ProtoInventoryGame.

    BankIIR_t: 0x630860 -> 0x61eca0 stores the vtable of that message. UpdateInventoryIIR_t:
    the constructor 0x635c50 stores it at +0x1c, and slot 7 (0x52d6a0) returns that object.
    """
    return {"inventory": reader.message_fields(
        reader.parse_message("ProtoInventoryGame", body.blob()))}


@decoder("n3TeleportIIR_t")  # 0x538370
def read_teleport(body: Body) -> Fields:
    """Read a teleport.

    +0x48 is PlayfieldProxyData: the apply method 0x5380e0 and 0x999600 read its field with
    the fallback DAT_02488314, which 0x461d40 sets to that message's default instance.
    """
    found = body.fields(TELEPORT_WORDS)
    found["playfield_48"] = reader.message_fields(
        reader.parse_message("PlayfieldProxyData", body.blob()))
    return found | body.fields("u54:u32 u58:u32 stream_5c:short_hex b78:bool")


@decoder("PlayfieldFIIR_t")  # 0x725570, base 0xea4c50
def read_playfield(body: Body) -> Fields:
    """Read the playfield the player enters."""
    found = body.fields("position:vec3")
    found["proxy"] = reader.message_fields(
        reader.parse_message("PlayfieldProxyData", body.blob()))
    found |= body.fields("u:u32 blob:hex values:u32*4")  # values: +0x68 to +0x74
    found["pvp_ruleset"] = found["values"][2]  # looked up by 0x7337a0; 0 is none
    instance = found["proxy"].get("model_id", {}).get("instance")
    if instance is not None:
        found["playfield_name"] = reader.text_name(reader.PLAYFIELD, instance)
    return found


# ---- FullPlayerCharacterIIR: 0xf32060, CoreFullPlayerCharacterIIR 0x631bd0 ------------------
UI_TOKENS = {  # Enums.Token, entered at 0xf4b850
    0: "InvalidToken", 1: "Anima_Point", 2: "Skill_Point", 3: "Prowess_Point", 10: "Cash",
    20: "Coupon_Barbershop", 21: "Coupon_PlasticSurgery", 50: "DLC_Token",
    51: "Scenario_Token", 52: "Agartha_Token1", 53: "Agartha_Token2", 54: "GoldenWeek_Token",
    70: "CashShop_Token", 90: "Major_Anima_Fragment", 91: "Minor_Anima_Fragment",
    100: "Solomon_Island_Token", 101: "Egypt_Token", 102: "Transylvania_Token",
    112: "Tokyo_Token", 150: "Apocalypse_Token", 200: "Heroic_Token",
    201: "Gold_Bullion_Token"}


def read_token(body: Body) -> Fields:
    """Read a currency; the balance as GetTokens gives it (0x68ebc0, weekly 0x68f340)."""
    token, earned, spent, weekly = body.value("(u8,u64,u64,u64)")
    entry = protocol_table("token_names.json").get(str(token), {})
    return {"token": token, "name": entry.get("name", UI_TOKENS.get(token)),
            "display": entry.get("display") or None, "earned": earned, "spent": spent,
            "weekly": weekly, "balance": max(earned - spent, 0)}


def read_tail_items(body: Body) -> list[Fields]:
    """Read an item list of the last part (0xf32e10)."""
    return [{"item": item_record(body), **body.fields("u40:u32")}
            for _ in range(body.encoded_count("tail items"))]


def player_names(found: Fields) -> dict[str, dict[int, str]]:
    """Return the texts of the ids in a player's own record."""
    items = [entry.get("item", {}).get("item_data", {}).get(key)
             for inventory in found["proto"].get("inventory", [])
             for entry in inventory.get("items", []) for key in ("template1", "template3")]
    return {
        "playfields": reader.text_names(
            reader.PLAYFIELD, [entry[0] for entry in found["map_6237b0"]]),
        "ability_bar": reader.text_names(
            reader.ABILITY, [entry[2] for entry in found["list_493ca0"]]),
        "spellbook": reader.text_names(
            reader.ABILITY, [entry[0] for entry in found["spellbook"]]),
        "quests": reader.text_names(
            reader.QUEST, [entry["head"][0] for entry in found["quest_states"]]),
        "items": reader.text_names(reader.ITEM, items),
        "lore_tags": reader.text_names(
            reader.LORE, found["proto"].get("character_tag", []))}


@decoder("FullPlayerCharacterIIR")
def read_full_player(body: Body) -> Fields:
    """Read the player's own character."""
    message = reader.parse_message("ProtoFullCharacterIIR", body.blob())
    found: Fields = {"proto": reader.message_fields(message)}
    if (number := body.one("u32")) != 0x17:
        raise reader.UnhandledBody(f"CoreFullPlayerCharacterIIR version {number:#x}")
    found["quests"] = [{"owner": body.one("u32"), **read_quest_record(body)}  # 0x73e900
                       for _ in range(body.one("u32"))]
    found |= body.fields("quest_ids:u32~")  # 0x493900
    # "state" has no source; the first word of head is a quest (claims audit, HISTORY.md
    # line 1352). 0x73eed0
    found["quest_states"] = [body.fields("head:u32*5 entries:(u32,u8)# tail:u32*3")
                             for _ in range(body.one("u32"))]
    found |= body.fields("pairs_4945e0:pair~ u32_list:u32# "
                         "map_6237b0:(u32,u8,u32*5,text)~ pairs_494400:pair~")
    # That the client's word "IdentityList" belongs to 0xe84c70 is not checked in code.
    found["identity_lists"] = [body.value("pair~", "identity list") for _ in range(2)]
    # The client reads the spellbook only when the byte at +0x109 is set. The message's
    # has_spellbook is taken for it: no writer of the byte was found, but the one message
    # without the flag is exact without the list and fails with it.
    found["spellbook"] = (body.value("(u32,u32,u32)~", "spellbook")  # 0x622720
                          if message.has_spellbook else [])
    found["tokens"] = [read_token(body) for _ in range(body.one("u32"))]
    found["list_493ca0"] = [body.value("u32*6") for _ in range(body.encoded_count("list"))]
    found |= body.fields("stats_int:pair#")
    found["stats_float"] = [(body.one("u32"), struct.unpack(">f", body.take(4))[0])
                            for _ in range(body.one("u32"))]
    found["tail_list"] = [{"u": body.one("u32"), "items_a": read_tail_items(body),
                           "items_b": read_tail_items(body)}  # 0xf327b0
                          for _ in range(body.encoded_count("tail list"))]
    found["stat_names"] = reader.stat_names(*(
        [stat for stat, _ in pairs] for pairs in (
            found["stats_int"], found["stats_float"], *found["identity_lists"])))
    found["names"] = player_names(found)
    return found


# ---- the way in ----------------------------------------------------------------------------
def read_layout(layout: str) -> Callable[[Body], Fields]:
    """Return the decoder of a fixed layout."""
    return lambda body: body.fields(layout)


DECODERS.update({name: read_layout(layout) for name, layout in LAYOUTS.items()})
DECODERS.update({name: read_dynel(after) for name, after in DYNELS.items()})


def class_name(opcode: int) -> str:
    """Return the class of an opcode, or the opcode in words."""
    found = protocol_table("passblob_names.json")["names"].get(f"{opcode:#010x}")
    return found[0]["name"] if found else f"opcode_{opcode:08x}"


def read_wrapped(name: str, body: Body) -> Fields:
    """Read a class that is one protobuf message of the same name (reader 0x15563f0)."""
    message = reader.parse_message(name, body.blob())
    return {"proto": message.DESCRIPTOR.full_name, "msg": reader.message_fields(message)}


@functools.cache
def enum_links(name: str) -> list[tuple[list[str], dict[int, str]]]:
    """Return the path and the names of each field of a class that holds an interface enum."""
    return [(link["field"].split("."), enum_group(link["enum"]))
            for link in protocol_table("enum_fields.json")["passblob_links"]
            if link["established"] and link["message"] == name]


@functools.cache
def enum_stats() -> dict[int, tuple[str, dict[int, str]]]:
    """Return the name and the names of the numbers of each stat that holds an enum."""
    return {link["stat"]: (link["name"], enum_group(link["enum"]))
            for link in protocol_table("enum_fields.json")["stat_links"]
            if link["established"]}


@functools.cache
def enum_group(group: str) -> dict[int, str]:
    """Return the names of the numbers of an enum; a number with several names gets all."""
    names: dict[int, str] = {}
    for one in protocol_table("ui_enums.json")["groups"][group]:
        known = names.get(one["number"])
        names[one["number"]] = f"{known} / {one['name']}" if known else one["name"]
    return names


def values_at(found: Any, path: list[str]) -> list[Any]:
    """Return the values at a path of field names, through every list on the way."""
    if isinstance(found, list):
        return [value for part in found for value in values_at(part, path)]
    if not path:
        return [found]
    return values_at(found[path[0]], path[1:]) if path[0] in found else []


def find_enum_names(name: str, found: Fields) -> dict[str, dict[int, str]]:
    """Return, by field or stat, the enum names of the numbers in a message."""
    names = {path[-1]: {number: group[number]
                        for number in sorted(set(values_at(found, path))) if number in group}
             for path, group in enum_links(name)}
    pairs = {"StatIIR_t": lambda: [(found["stat"], found["value"])],
             "StatUpdateIIR_c": lambda: found["stats"],
             "FullPlayerCharacterIIR": lambda: found["stats_int"]}.get(name, list)()
    for stat, value in pairs:
        label, group = enum_stats().get(stat, ("", {}))
        if value in group:
            names.setdefault(label, {})[value] = group[value]
    return {label: numbers for label, numbers in names.items() if numbers}


def decode_passblob(arguments: bytes) -> tuple[Fields, Fields | None, str]:
    """Return the head, the fields and the result of a PassBlob."""
    if len(arguments) < HEADER.size:
        raise ValueError(f"a PassBlob of {len(arguments)} bytes has no header")
    _, opcode, kind, instance = HEADER.unpack_from(arguments)
    name = class_name(opcode)
    head = {"class": name, "opcode": opcode, "target": (kind, instance),
            "flag": arguments[FLAG_PLACE] if len(arguments) > FLAG_PLACE else None}
    body = Body(arguments[FLAG_PLACE + 1:])
    try:
        if name in DECODERS:
            found = DECODERS[name](body)
        elif reader.message_key(name) in reader.message_classes():
            found = read_wrapped(name, body)
        else:
            return head, None, "unhandled"
    except reader.UnhandledBody as reason:
        return head, {"unhandled": str(reason)}, "unhandled"
    except reader.BodyError as reason:
        return head, {"error": str(reason)}, "error"
    if body.at_end():
        if names := find_enum_names(name, found):
            found["enum_names"] = names
        return head, found, "exact"
    return head, found, f"mismatch ({body.position}/{len(body.data)})"
