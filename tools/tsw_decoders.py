"""PassBlob body decoders for TheSecretWorldDX11 v1.15 (layouts from the client's ReadSubClass code).

decode_passblob(args) -> (class_name, fields_dict or None, status)
  args = PassBlob argument bytes: u32 len, u32 opcode, u32 target_type, u32 target_inst, u8 flag, body...
  status: "exact" (body fully consumed), "mismatch" (decoder ran but left/over-read bytes),
          "error" (decoder raised), "unhandled" (no decoder for this class).
Every hand decoder cites its reader function. A layout only counts once it consumes every instance exactly.
"""
import os, json, struct, re, html

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_names = json.load(open(os.path.join(PROJ, "protocol", "passblob_names.json")))["names"]

def class_of(opcode):
    c = _names.get(f"{opcode:#010x}")
    return c[0]["name"] if c else f"opcode_{opcode:08x}"

class R:
    """Big-endian BinaryStream reader (TSW client)."""
    def __init__(self, b): self.b, self.o = b, 0
    def u8(self): v = self.b[self.o]; self.o += 1; return v
    def bool(self): return self.u8() != 0
    def u16(self): v = struct.unpack_from(">H", self.b, self.o)[0]; self.o += 2; return v
    def u32(self): v = struct.unpack_from(">I", self.b, self.o)[0]; self.o += 4; return v
    def i32(self): v = struct.unpack_from(">i", self.b, self.o)[0]; self.o += 4; return v
    def f32(self): v = struct.unpack_from(">f", self.b, self.o)[0]; self.o += 4; return round(v, 3)
    def u64(self): v = struct.unpack_from(">Q", self.b, self.o)[0]; self.o += 8; return v
    def str(self):
        n = self.u16(); s = self.b[self.o:self.o + n].decode("utf-8", "replace"); self.o += n; return s
    def key(self): v = self.b[self.o:self.o + 16].hex(); self.o += 16; return v
    def vec3(self): return (self.f32(), self.f32(), self.f32())
    def id32(self): return (self.u32(), self.u32())
    def done(self): return self.o == len(self.b)

DECODERS = {}
def decoder(*names):
    def reg(fn):
        for n in names: DECODERS[n] = fn
        return fn
    return reg

# ---- simple classes ---------------------------------------------------------
@decoder("n3ToClientQuitIIR_t")            # reader 0x535a30; target = object leaving view
def _quit(r): return {"playfield": r.u32()}  # same value as NPCMapIndicatorIIR.playfield_instance

@decoder("QuestGoalIIR")                    # reader 0x7397d0 (5 x u32): task (LDB 50301), goal (LDB 50304), state, +2
def _qgoal(r):
    d = {"tier": r.u32(), "goal": r.u32(), "state": r.u32(), "u4": r.u32(), "u5": r.u32()}
    d["task_name"] = _ldb_one(LDB_TASK, d["tier"]); d["goal_text"] = _ldb_one(LDB_GOAL, d["goal"])
    return d

@decoder("n3ToClientFadeIIR_t")             # reader 0x537c50
def _fade(r): return {"instance": r.u32()}

# Stat names (Enums.Stat), extracted by tools/stat_names.py -> protocol/stat_names.json
_STAT_NAMES = {}
_p = os.path.join(PROJ, "protocol", "stat_names.json")
if os.path.exists(_p):
    _STAT_NAMES = {int(k): v for k, v in json.load(open(_p)).items()}
# Game text (LDB, protocol/ldb/ldb_en.tsv from tools/ldb_extract.py; local only, not in git). Categories used:
#   50200 item names, 50210 ability names, 50220 feat names, 50300 quest names, 52000 playfield names,
#   55701 lore node names (titles, society ranks, lore).
#   50301 quest task names, 50304 quest goal texts.
LDB_ITEM, LDB_ABILITY, LDB_FEAT, LDB_QUEST, LDB_PLAYFIELD, LDB_LORE = 50200, 50210, 50220, 50300, 52000, 55701
LDB_TASK, LDB_GOAL = 50301, 50304
def _ldb_one(cat, i):
    return _ldb_names(cat, [i]).get(i)
_LDB = None
def _ldb_names(cat, ids):
    """{id: text} for ids that have text in LDB category `cat` ({} if the LDB extract is not present)."""
    global _LDB
    if _LDB is None:
        _LDB = {}
        p = os.path.join(PROJ, "protocol", "ldb", "ldb_en.tsv")
        if os.path.exists(p):
            import csv
            for row in csv.reader(open(p, encoding="utf-8"), delimiter="\t"):
                if len(row) >= 3 and row[0].isdigit() and row[1].isdigit() and row[2].strip():
                    _LDB.setdefault(int(row[0]), {})[int(row[1])] = row[2]
    d = _LDB.get(cat, {})
    return {i: d[i] for i in ids if isinstance(i, int) and i in d}

def _stat_names(*id_lists):
    """{id: name} for the stat ids present (added alongside raw fields; unknown ids are omitted)."""
    return {i: _STAT_NAMES[i] for ids in id_lists for i in ids if i in _STAT_NAMES}

@decoder("StatIIR_t")                       # reader 0x7144c0
def _stat(r):
    d = {"stat": r.u32(), "value": r.i32()}
    d["stat_names"] = _stat_names([d["stat"]]); return d

@decoder("FloatStatIIR")                    # reader 0x4a07f0 (vtable 0x1894050 slot 8; 2026-11-14, Queue D): u32 +0x2c,
def _float_stat(r):                         # u32 stored with movss into +0x30; apply 0x714800 passes both to a stat setter
    d = {"stat": r.u32(), "value": r.f32()}
    d["stat_names"] = _stat_names([d["stat"]]); return d

@decoder("LootSpecialLootUpdateIIR_c")      # reader 0x638c50 (vtable 0x18c36e8 slot 8; 2026-11-14, Queue D): plain u32
def _loot_special(r):                       # count, then n x (u32 key, u32, u32); the two values go into a map entry
    return {"entries": [(r.u32(), r.u32(), r.u32()) for _ in range(r.u32())]}

@decoder("SetMorphValueIIR_c")              # reader 0x63f880 (vtable 0x18c46f4 slot 8; 2026-11-14, Queue D): string
def _set_morph_value(r):                    # (0x458470), u32 +0x48, bool +0x4c, u32 +0x50; no naming strings
    return {"name": r.str(), "u48": r.u32(), "b4c": r.bool(), "u50": r.u32()}

@decoder("LookAtIIR_t")                     # reader 0x63be60
def _lookat(r): return {"target": r.id32(), "u3": r.u32(), "u4": r.u32()}

@decoder("ThreatLevelIIR_c")                # reader 0x63b610
def _threat(r): return {"level": r.u32(), "flag": r.bool()}

@decoder("HateListUpdateIIR")               # reader 0x63b7c0
def _hate(r): return {"flag": r.bool(), "char": r.id32(), "value": r.u32()}

@decoder("GroundEffectIIR_t")               # reader 0x633ab0
def _ground(r): return {"values": [r.u32() for _ in range(4)]}

@decoder("SetPosIIR_c")                     # reader 0x8143a0: 7 floats (position + orientation) + bool
def _setpos(r): return {"pos": r.vec3(), "rot": (r.f32(), r.f32(), r.f32(), r.f32()), "flag": r.bool()}

@decoder("QuestIIR_c")                      # reader 0x63c1f0; values[2] is a task id (LDB 50301)
def _questiir(r):
    d = {"values": [r.u32() for _ in range(4)]}
    d["task_name"] = _ldb_one(LDB_TASK, d["values"][2]); return d

@decoder("MagicBuffIIR_c")                  # reader 0x636120, sub-block 0x6f2bc0 (7 x u32)
def _buff(r):
    # Names from the client: the apply method 0x636450 logs "MagicBuffIIR_c::Activate, UpdateBuff with parameters:
    # BuffTemplate (+0x2c) CasterID (+0x3c) CastingLevel (+0x38) Counter (+0x30) CounterType (+0x34)
    # CounterTimeLeft (+0x78, printed / 100)"; +0x44 is the "remaining time" argument of CoreMagicHolder::UpdateBuff
    # (0x67c080). flag1/flag2/block/time feed CoreMagicHolder::ActivateBuff (0x67b570) without names: kept as is.
    d = {"spell": r.u32(), "mode": r.u8(), "caster": r.id32()}
    m = d["mode"]
    if m == 0:      # add (ActivateBuff + UpdateBuff)
        d.update(counter=r.u32(), counter_type=r.u32(), remaining_time=r.u32(), flag1=r.bool(), flag2=r.bool(),
                 block=[r.u32() for _ in range(7)], casting_level=r.u32(), time=r.u64())
    elif m == 2:    # update (UpdateBuff)
        d.update(counter=r.u32(), counter_type=r.u32(), remaining_time=r.u32(), casting_level=r.u32(),
                 counter_time_left=r.u32())
    elif m == 1:    # remove
        d.update(flag=r.bool())
    d["spell_name"] = _ldb_one(LDB_ABILITY, d["spell"])
    return d

@decoder("StatUpdateIIR_c")                 # reader 0x634980: list (stat,value), list (u32,u32), list (u32,str)
def _stats(r):
    n1 = r.u32(); s1 = [(r.u32(), r.i32()) for _ in range(n1)]
    n2 = r.u32(); s2 = [(r.u32(), r.u32()) for _ in range(n2)]
    n3 = r.u32(); s3 = [(r.u32(), r.str()) for _ in range(n3)]
    return {"stats": s1, "list2": s2, "strings": s3,
            "stat_names": _stat_names([s for s, _ in s1], [s for s, _ in s2], [s for s, _ in s3])}

@decoder("CharDCMoveIIR_t")                 # reader 0x63e470 -> 0x63e530 (flag-driven), mode-1 extra 0x500860
def _move(r):
    flags = r.u8()
    d = {"flags": flags, "pos": r.vec3()}
    if not flags & 0x10: d["vec_a"] = r.vec3()
    else: d["a1"] = r.f32()
    d["f6"] = r.f32()
    mode = r.u8(); d["mode"] = mode
    if mode < 8:
        if not flags & 0x04: d["vec_b"] = r.vec3()
        if not flags & 0x08: d["vec_c"] = r.vec3(); d["c_flag"] = r.bool()
        d["f11"] = r.f32()
        if mode == 1: d["u16"] = r.u16()
    if not flags & 0x02: d["vec_d"] = r.vec3()
    d["f14"] = r.f32()
    d["b1"], d["b2"], d["b3"] = r.bool(), r.bool(), r.bool()
    return d

# ---- BehaviorControlCenterIIR_c (abilities / commands) ------------------------
class Unhandled(Exception):
    pass

_BCC_NAMES = {}
_p = os.path.join(PROJ, "protocol", "bcc_commands.json")
if os.path.exists(_p):
    _BCC_NAMES = {int(k): v["name"] for k, v in json.load(open(_p)).items()}

def _cmd_magic(r):                          # MagicCommand_c read 0x9d2e40
    d = {"spell": r.u64()}
    no_pos = r.u8()
    if no_pos != 1: d["target_pos"] = r.vec3()
    d.update(u18c=r.u32(), u188=r.u32(), ud8=r.u32(), b160=r.bool(), b214=r.bool(), b215=r.bool(), b216=r.bool(),
             u26c=r.u32(), u270=r.u32(), u274=r.u32())
    if r.u32() == 1: d["extra"] = [r.u32() for _ in range(7)]
    return d
def _cmd_equip(r):                          # EquipItemCommand_c read 0x6c0d00 (no naming strings: fields by offset)
    d = {"id_110": r.id32(), "u118": r.u32(), "id_11c": r.id32(), "u124": r.u32(), "id_128": r.id32(), "u130": r.u32()}
    if r.u8():                              # flag byte, then the item record (0x539f00) and a u32 (+0x178)
        d["item"] = _item_record(r); d["u178"] = r.u32()
    d.update(b174=r.bool(), u17c=r.u32(), b180=r.bool())
    return d
def _cmd_use_item(r):                       # UseItemCommand_c read 0x6aea60 (fields by offset)
    d = {"id_108": r.id32(), "u110": r.u32()}
    if r.u8(): d["item"] = _item_record(r)  # flag byte, then the item record (0x539f00)
    return d
_BCC_CMD = {
    1:  lambda r: {"values": [r.u32() for _ in range(5)]},              # TransitionCommand_c 0x6a9a20
    4:  _cmd_magic,
    9:  _cmd_equip,
    14: _cmd_use_item,
    18: lambda r: {"dynel": r.id32(), "u": r.u32()},                     # UseDynelCommand 0x6af350
    22: lambda r: {"u": r.u32()},                                        # UseCharacterCommand_c 0x69d3a0
    # PlayAnimationCommand_c 0x6a8ac0 (read 2026-11-10, capture Kingsmouth\...\Draugnet): bool +0x131, bool +0x130,
    # u32 +0x12c, a standard string (0x458470), u32 +0x134 (no naming strings: fields by offset)
    29: lambda r: {"b131": r.bool(), "b130": r.bool(), "u12c": r.u32(), "text": r.str(), "u134": r.u32()},
    37: lambda r: {"u108": r.u32(), "u128": r.u32()},                    # ReviveCommand_c 0x6b02c0 (2026-11-10)
    36: lambda r: {"pos": r.vec3(), "dynel": r.id32()},                  # ClimbingCommand_c 0x6a73a0
    48: lambda r: {"u": r.u32(), "b": r.u8()},                           # CycleToNextWeaponCommand 0x9dd6a0
    # FastTravelCommand::ReadSubClass 0x9d08c0 (its own log string; read 2026-11-10, capture Inventory\Inventory_Gear_Bars):
    # two u32 stored at +0x108/+0x10c like an ID32 (no naming strings for the fields)
    50: lambda r: {"id_108": r.id32()},
    42: lambda r: {"u1": r.u32(), "animation": r.str(), "u2": r.u32(), "duration": r.f32(),   # ObjectInteractionCommand
                   "u3": r.u32(), "text": r.str(), "u4": r.u32()},       # 0x6a84a0 (optional u32 at +0x168 not seen)
}
_BCC_EMPTY = {2, 5, 7, 11, 12, 21, 31, 38, 41, 46}   # slot-36 read is the empty stub 0x11d1ec0
_BCC_CMD_PHASES = {2, 3, 4, 5, 7, 10, 15, 16, 18, 19}

@decoder("BehaviorControlCenterIIR_c")      # reader 0x540a00; command class map 0x663a00; base 0x663d40
def _bcc(r):
    d = {"phase": r.u8()}
    ph = d["phase"]
    if ph in (6, 8, 9, 13, 17):
        return d
    if ph in (11, 12):
        d["u"] = r.u32(); return d
    if ph == 14:
        d["u"] = r.u32()
    elif ph not in _BCC_CMD_PHASES:
        raise Unhandled(f"phase {ph}")
    cid = r.u32(); d["command_id"] = cid
    if cid == 0:
        return d
    d["command"] = _BCC_NAMES.get(cid, f"?{cid}")
    n = r.u32(); raw = r.b[r.o:r.o + n]; r.o += n
    p = _proto_setup()
    if p:
        desc = p["msgs"].get("commandmessage")
        m = p["mf"].GetMessageClass(desc)(); m.ParseFromString(raw)
        if m.ByteSize() != len(raw): raise ValueError("CommandMessage size")
        d["message"] = p["jf"].MessageToDict(m, preserving_proto_field_name=True)
    else:
        d["message_raw"] = raw.hex()
    if cid in _BCC_EMPTY:
        return d
    fn = _BCC_CMD.get(cid)
    if fn is None:
        raise Unhandled(f"command class {cid} ({d['command']})")
    d.update(fn(r))
    return d

# ---- MoveTaskIIR_c (NPC movement) -------------------------------------------
# reader 0x814a50: bool, vec3, task. Task = u8 type -> factory table DAT_024d42c4 (0x81a790), read = vtable+0x3c
_MT_NAMES = {0: "Wait", 1: "Path", 2: "Rotate", 3: "Jump", 4: "List", 5: "Ballistic", 6: "Animated", 7: "Formation",
             8: "Track", 9: "Link", 10: "SetPos", 11: "GroundAlign", 12: "ParameterizedBallistic", 13: "KnockUp",
             14: "ActiveDodge"}
def _mt_wait_base(r):                       # WaitMoveTask read 0x81cad0: u8 flags; if !(f&1): f32 duration, remaining
    f = r.u8(); d = {"wait_flags": f}
    if not f & 1: d["duration"], d["remaining"] = r.f32(), r.f32()
    return d
def _mt_tail(r):                            # 0x817760
    return {"t_b": r.bool(), "t_u1": r.u32(), "t_c": r.u8(), "t_u2": r.u32(), "t_u3": r.u32()}
def _mt_path(r):                            # PathMoveTask read 0x81c040
    d = _mt_wait_base(r); fl = r.u16(); d["path_flags"] = fl
    if fl & 0x10: d["p10"] = r.u32()
    if fl & 0x20: d["p20"] = r.u32()
    if fl & 1:
        d["ref"] = (r.u16(), r.u16())
    else:
        d["points"] = [r.vec3() for _ in range(r.u32())]
    d.update(_mt_tail(r)); return d
def _movetask(r, depth=0):
    t = r.u8()
    d = {"type": _MT_NAMES.get(t, t)}
    if t == 0:
        d.update(_mt_wait_base(r))
    elif t == 1:
        d.update(_mt_path(r))
    elif t == 2:                            # RotateMoveTask read 0x81af40: vec3, quaternion, 2 bools
        d.update(vec=r.vec3(), quat=(r.f32(), r.f32(), r.f32(), r.f32()), b1=r.bool(), b2=r.bool())
    elif t == 3:                            # JumpMoveTask read 0x81e1a0: one byte
        d["jump"] = r.u8()
    elif t == 6:                            # AnimatedMoveTask read 0x81e7b0: animation name
        d["animation"] = r.str()
    elif t == 14:                           # ActiveDodgeMoveTask read 0x81de50: PathMoveTask + u32
        d.update(_mt_path(r)); d["dodge"] = r.u32()
    elif t == 11:                           # GroundAlignMoveTask read 0x81f340: one byte
        d["align"] = r.u8()
    elif t in (5, 12):                      # BallisticMoveTask 0x81d3c0: wait base, 10 x u32, bool
        d.update(_mt_wait_base(r)); d["ballistic"] = [r.u32() for _ in range(10)]; d["b"] = r.bool()
        if t == 12:                         # ParameterizedBallisticMoveTask 0xf3e720: + u8, 2 x u32, 2 x bool
            d.update(p8=r.u8(), p1=r.u32(), p2=r.u32(), pb1=r.bool(), pb2=r.bool())
    elif t == 7:                            # FormationMoveTask read 0x81eed0 (2026-11-11, capture Travel\Death_Travel):
        # ID32 +0x04/+0x08, three floats +0x0c..+0x14 (finite-checked; its log calls them "offset"), u32 +0x18
        d.update(id_04=r.id32(), offset=r.vec3(), u18=r.u32())
    elif t == 8:                            # TrackMoveTask read 0x81d180 (no wait base)
        d.update(target=r.id32(), b1=r.bool(), u1=r.u32(), u2=r.u32(), b2=r.bool())
    elif t == 10:                           # SetPosMoveTask read 0x81dff0 (vtable 0x18f393c +0x3c; 2026-11-14, Queue D):
        # 7 x u32 into +0x04..+0x1c, read as floats like RotateMoveTask's vec3 + quaternion
        d.update(pos=r.vec3(), rot=(r.f32(), r.f32(), r.f32(), r.f32()))
    elif t == 13:                           # KnockUpMoveTask read 0xf3eeb0 (vtable 0x1991914 +0x3c; 2026-11-14, Queue D):
        # wait base (0x81cad0), 7 x u32 into +0x1c..+0x34, bool +0x38
        d.update(_mt_wait_base(r)); d["knockup"] = [r.u32() for _ in range(7)]; d["b"] = r.bool()
    elif t == 4:                            # ListMoveTask read 0x818ca0: wait base, u8 current, u8 count, tasks
        d.update(_mt_wait_base(r)); d["current"] = r.u8()
        n = r.u8(); d["tasks"] = [_movetask(r, depth + 1) for _ in range(n)]
    else:
        raise Unhandled(f"move task type {t} ({_MT_NAMES.get(t)})")
    return d

# NOT REGISTERED YET: the WaitMoveTask base layout above is wrong (396/1196 mismatches on the League capture).
# Observed List task bytes after the type: "01 01 02 01 01 00 00 00 00 00", u8 count, then count x vec3 points,
# then more fields -- so List carries path points, not nested tasks, in at least some cases.
# Re-derive from WaitMoveTask 0x81cad0 (has conditional parts) and ListMoveTask 0x818ca0 before enabling.
@decoder("MoveTaskIIR_c")
def _movetask_iir(r):
    return {"flag": r.bool(), "pos": r.vec3(), "task": _movetask(r)}

# ---- SimpleCharFullUpdateIIR_t (character comes into view) ------------------
# reader 0x9a9d50 (main) -> tail 0xf1ab60. Several containers encode their count as (count+1)*1009
# (0x3f1, checked with value % 1009 == 0). Non-empty complex containers are not decoded yet -> Unhandled.
def _enc_count(r, what):
    v = r.u32()
    if v % 1009: raise ValueError(f"{what}: count {v} not a multiple of 1009")
    return v // 1009 - 1
def _blob(r):
    n = r.u32(); v = r.b[r.o:r.o + n]; r.o += n; return v

# Field -> stat, from the apply method 0x9a9950 (secondary vtable; its 'this' is the object + 0x1c per the RTTI locator
# at 0x19f8410, so member offset = apply offset + 0x1c). Checked against separately sent stat values: Demeanor 2/2,
# RankTag 8/8, SelectedTag 8/8, BloodParticle 21/21.
_SCFU_HEAD = ("ActiveWeapon", "Demeanor", "EncounterType", "Band", "CharVisualRadius")
_SCFU_STATS = ("CurrentBlueShield", "CurrentPinkShield", "CurrentRedShield",
               "AbsoluteBlueShield", "AbsolutePinkShield", "AbsoluteRedShield", "PercentBlueShield",
               "PercentPinkShield", "PercentRedShield", "PlayerAegisShieldType", "PlayerAegisShieldStrength",
               "PlayerAegisShieldHeal", "PlayerAegisShieldStrengthMax", "IsANightmareMob", "ColorCodedDamageType",
               "AegisPowerRank")
# e_GradeType (stat 2000561): the UI's own constants (Nametag.as GRADE_NORMAL = 0, GRADE_SWARM = 1, GRADE_ELITE = 2;
# TargetInfo shows MT_Swarm / MT_Elite icons and the GenericGUI texts Con_Swarm / Con_Elite for 1 / 2)
_GRADE_TYPES = {0: "Normal", 1: "Swarm", 2: "Elite"}
_WEAR_SLOTS = {6: "First_WeaponSlot", 8: "Second_WeaponSlot", 20: "Aux_WeaponSlot", 21: "Fourth_WeaponSlot"}   # Enums

@decoder("SimpleCharFullUpdateIIR_t")
def _scfu(r):
    d = {"transform_proto": _blob(r).hex()}          # u32 len + protobuf (parent-class transform)
    ver = r.u8()
    if ver != 2: raise ValueError(f"version {ver}")
    # Field meanings come from the apply method 0x9a9950, which writes these members into the character as stats
    # (see _SCFU_HEAD above and PASSBLOB.md "Spawn field meanings").
    d["b1"] = r.u8(); d["head"] = [r.u32() for _ in range(5)]; d["spawn_animation"] = r.str()
    d["head2"] = [r.u32() for _ in range(3)]; d["flag1"] = r.bool()
    d["list1"] = [r.u32() for _ in range(r.u32())]
    d["stats"] = [r.u32() for _ in range(16)]; d["flag2"] = r.bool(); d["tail_a"] = (r.u32(), r.u32())
    d["named"] = dict(zip(_SCFU_HEAD, d["head"]), ActiveWeaponSlot=_WEAR_SLOTS.get(d["head"][0]),
                      SpawnAnimationOverride=d["spawn_animation"], GradeType=d["head2"][0],
                      GradeTypeName=_GRADE_TYPES.get(d["head2"][0]), RankTag=d["head2"][1],
                      SelectedTag=d["head2"][2], DisableTargetDecal=d["flag1"], **dict(zip(_SCFU_STATS, d["stats"])),
                      ZebraFactor=d["tail_a"][0],
                      BloodParticle=d["tail_a"][1] - (1 << 32) if d["tail_a"][1] >= 1 << 31 else d["tail_a"][1])
    # head2[1] / head2[2] are lore nodes (RankTag = society rank, SelectedTag = chosen title) for the local player
    lore = _ldb_names(LDB_LORE, [d["head2"][1], d["head2"][2]])
    if lore: d["lore_names"] = lore
    # tail 0xf1ab60
    tv = r.u8()
    if tv != 0x61: raise ValueError(f"tail version {tv:#x}")
    d["t_u32"] = r.u32(); d["t_proto"] = _blob(r).hex()
    d["t_list"] = [r.u32() for _ in range(r.u32())]
    d["t_blob"] = _blob(r).hex()                     # 0x899720 (chunked, = u32 len + bytes)
    # 0xf1b1d0: k x { u32 key, 0xf1b640: enc count m, m x (u32, 0x67b460 block = 12 x u32) }
    # (block size from data: fits all observed sizes; 0x67b460 reads >= 11 u32 with conditionals)
    k = _enc_count(r, "items_f1b1d0"); d["items"] = []
    for _ in range(k):
        key = r.u32(); m = _enc_count(r, "items_f1b640")
        d["items"].append({"key": key, "entries": [(r.u32(), [r.u32() for _ in range(12)]) for _ in range(m)]})
    n = r.u32()                                      # 0x8e6510: n x (u32, u32, u32, str)
    d["entries"] = [(r.u32(), r.u32(), r.u32(), r.str()) for _ in range(n)]
    d["list_632d30"] = [(r.u32(), r.u8()) for _ in range(_enc_count(r, "items_632d30"))]   # local player's feats
    if d["list_632d30"]: d["feat_names"] = _ldb_names(LDB_FEAT, [i for i, _ in d["list_632d30"]])
    d["list_f1b340"] = [([r.u32() for _ in range(3)], r.u8())                       # 0xf17d70
                        for _ in range(_enc_count(r, "items_f1b340"))]
    d["pairs1"] = [(r.u32(), r.u32()) for _ in range(r.u32())]
    d["pairs2"] = [(r.u32(), r.u32()) for _ in range(r.u32())]
    d["pairs_494400"] = [(r.u32(), r.u32()) for _ in range(_enc_count(r, "items_494400"))]
    d["pairs_f1b3d0"] = [(r.u32(), r.u32()) for _ in range(_enc_count(r, "items_f1b3d0"))]
    return d

# ---- SimpleDynelFullUpdateIIR_c (object comes into view) --------------------
def _dynel_record(r):
    """0x68d680 (read 2026-11-10; no naming strings, so fields by offset in the record): u32 +0x00, u32 +0x04 (seen as
    an RDB type, e.g. 1010030), two standard strings (0x458470) +0x08 / +0x24, a signed u32 count and count x 6 u32
    (vector +0x40), six f32 +0x50..+0x64 (the reader derives centre = lo + (hi - lo) / 2 and half-size from them, so a
    box: lo xyz then hi xyz), u32 +0xc0, u32 +0xc4, u8 bool +0xc8. Replaces the earlier data fit (u16 + string, 8 x u32
    tail), which read the same bytes: the 'u16' was the empty first string."""
    d = {"u1": r.u32(), "rdb_type": r.u32(), "text_08": r.str(), "text_24": r.str()}
    n = r.i32(); d["records"] = [[r.u32() for _ in range(6)] for _ in range(max(n, 0))]
    d["box_lo"] = r.vec3(); d["box_hi"] = r.vec3()   # names unverified: two vec3 read as a box; no source ties them (claims audit, HISTORY.md line 1352)
    d.update(uc0=r.u32(), uc4=r.u32(), b=r.u8())
    return d

# Both full-update classes below begin with the same u32-length protobuf blob as SimpleCharFullUpdateIIR_t (named
# transform_proto there); it is read before the class's own slot-8 reader, by code not yet traced. Its framing is
# proven by the exact decodes, its reader is not.
@decoder("SimpleDynelFullUpdateIIR_c")      # slot-8 reader 0x636e00: 0x899a50 (proto blob into +0x5c), 0x68d680 (+0xb0)
def _sdfu(r):
    d = {"transform_proto": _blob(r).hex(), "info_proto": _blob(r).hex()}
    d.update(_dynel_record(r))
    return d

@decoder("TombStoneFullUpdateIIR_c")        # derives from SimpleDynelFullUpdateIIR_c; slot-8 reader 0x638560 =
def _tombstone(r):                          # 0x636e00's reads, then u32 +0x17c, +0x180, +0x184 (read 2026-11-10)
    d = _sdfu(r)
    d.update(u17c=r.u32(), u180=r.u32(), u184=r.u32())
    return d

# ---- smaller classes (batch 1) ----------------------------------------------
# ---- team and cabal classes (slot-8 readers read 2026-11-10; captures Group\TradeCabalGroup, Group\MoreCabal; no naming
# strings, so fields by object offset) ----------------------------------------------------------------------------
@decoder("AddToGroupIIR_c")                 # reader 0x63a9c0: ID32 +0x2c, ID32 +0x34
def _add_to_group(r): return {"id_2c": r.id32(), "id_34": r.id32()}

@decoder("RemoveFromGroupIIR_c")            # reader 0x63ac10: ID32 +0x2c
def _remove_from_group(r): return {"id_2c": r.id32()}

@decoder("GuildUpdateIIR_c")                # reader 0x49b350: 1-byte bool +0x2c, string +0x30 (0x4582e0, standard encoding)
def _guild_update_iir(r): return {"b2c": r.u8(), "text_30": r.str()}

@decoder("PetIIR_c")                        # reader 0x63b3a0 (2026-11-10, capture Shopping\ActualSelling, SummonPet)
def _pet_iir(r):
    """u32 mode +0x2c; when mode is 0 or 1 a pair of u32 (+0x30, +0x34, stored like an ID32); when mode is 0 three more
    u32 in the order +0x38, +0x40, +0x3c. No naming strings: fields by object offset."""
    d = {"mode_2c": r.u32()}
    if d["mode_2c"] in (0, 1): d["id_30"] = r.id32()
    if d["mode_2c"] == 0: d.update(u38=r.u32(), u40=r.u32(), u3c=r.u32())
    return d

@decoder("UpdateInventoryIIR_t")
def _update_inventory_iir(r):
    """Protobuf-wrapped class (PASSBLOB.md): slot 8 is the shared 0x15563f0, the body is u32 length + protobuf. Which
    message: the constructor 0x635c50 stores ProtoInventoryGame's vtable at +0x1c, and slot 7 (0x52d6a0) returns
    this + 0x1c. The name-matched generic path cannot find it (no message is named after the class)."""
    return {"inventory": _bank(r)["inventory"]}

@decoder("StopIIR_c")                       # reader 0x814e00: 7 floats (position + rotation)
def _stop(r): return {"pos": r.vec3(), "rot": (r.f32(), r.f32(), r.f32(), r.f32())}

@decoder("AreaFormulaIIR_t")                # reader 0x6331a0 -> 0x495d60 (enc list ID32), 0x633730 (enc list vec3)
def _areaformula(r):
    targets = [r.id32() for _ in range(_enc_count(r, "targets"))]
    formula = r.u32()                                       # a spell id (LDB 50210)
    points = [r.vec3() for _ in range(_enc_count(r, "points"))]
    return {"targets": targets, "formula": formula, "points": points, "u": r.u32(),
            "spell_name": _ldb_one(LDB_ABILITY, formula)}

@decoder("LockedToChangedIIR_t", "NewAllowedLooterIIR_c", "NewCurrentLooterIIR_c")   # shared reader 0x63ac10
def _id32_only(r): return {"char": r.id32()}

@decoder("DestructibleFullUpdateIIR_c")     # reader 0x6379b0: same base as SimpleDynelFull, then 5 x u32
def _destructible(r):
    d = _sdfu(r)
    d["destructible"] = [r.u32() for _ in range(5)]
    return d

@decoder("ClimbingDynelFullUpdateIIR_c")    # reader 0x6371a0: SimpleDynelFull base + u32
def _climbing(r):
    d = _sdfu(r); d["climb"] = r.u32(); return d

@decoder("LootBagFullUpdateIIR_c")          # reader 0x6381c0: SimpleDynelFull base + 0x899a50 blob (loot protobuf)
def _lootbag(r):
    d = _sdfu(r); d["loot_proto"] = _blob(r).hex(); return d

@decoder("SimpleDynelVisualChangeIIR_c")    # reader 0x639cb0: u32 change type, then per type
def _visual(r):
    t = r.u32(); d = {"type": t}
    if t in (0, 1, 7, 8):  d["str"] = r.str()
    elif t in (4, 6, 9, 10, 11): d["value"] = r.u32()
    elif t == 5:           d["values"] = (r.u32(), r.u32())
    elif t in (2, 3):      d["values"] = [r.u32() for _ in range(3)]; d["vec"] = r.vec3()   # + 0x477390 (3 x u32)
    elif t == 12:          d["floats"] = [r.f32() for _ in range(12)]                       # 0x882810
    else: raise Unhandled(f"visual change type {t}")
    return d

# ---- smaller classes (batch 3) ----------------------------------------------
@decoder("RegenIIR")                        # reader 0x6329e0
def _regen(r): return {"value": r.u32()}

@decoder("ChainSpellIIR_t")                 # reader 0x633f20: caster, target, spell, 0x6f2bc0 block (7 u32), u32, bool
def _chain(r):
    d = {"caster": r.id32(), "target": r.id32(), "spell": r.u32(),
         "block": [r.u32() for _ in range(7)], "u": r.u32(), "flag": r.bool()}
    d["spell_name"] = _ldb_one(LDB_ABILITY, d["spell"]); return d

@decoder("CombatLogIIR")                    # reader 0xf33360: u32 n x 5 u32, then 3 u32
def _combatlog(r):
    entries = [[r.u32() for _ in range(5)] for _ in range(r.u32())]   # entry[1] is a spell/effect id (LDB 50210)
    return {"entries": entries, "tail": [r.u32() for _ in range(3)],
            "spell_names": _ldb_names(LDB_ABILITY, [e[1] for e in entries])}

@decoder("LootRemoveItemsIIR_c")            # reader 0x638f70: u32, 0x493900 enc list of u32
def _lootremove(r):
    d = {"u": r.u32()}
    d["items"] = [r.u32() for _ in range(_enc_count(r, "items"))]
    return d

@decoder("UpdateSimpleDynelIIR_c")          # reader 0x6374a0: u32 kind, then (kind 0) 7 flags
def _upd_dynel(r):
    k = r.u32()
    if k != 0: raise Unhandled(f"UpdateSimpleDynel kind {k}")
    return {"kind": k, "flags": [r.bool() for _ in range(7)]}

@decoder("FormatFeedbackIIR_t")             # reader 0x5b6a90: 3 x u32, str (remoteformat), u32
def _feedback(r):
    return {"u": [r.u32() for _ in range(3)], "text": r.str(), "tail": r.u32()}

# ---- smaller classes (batch 4) ----------------------------------------------
@decoder("GameTimeIIR_t")                   # reader 0x52d440
def _gametime(r): return {"values": [r.u32() for _ in range(5)]}

@decoder("CharacterActionIIR_t")            # reader 0x63af00
def _charaction(r): return {"values": [r.u32() for _ in range(8)]}

@decoder("AutoToggleCombatIIR_c")           # reader 0xf30b80
def _autotoggle(r): return {"value": r.u8()}

@decoder("QuestCooldownIIR")                # reader 0x73aed0: u32, 0x493900 enc list of u32, u32, bool
def _qcooldown(r):
    d = {"u": r.u32()}
    d["quests"] = [r.u32() for _ in range(_enc_count(r, "quests"))]
    d["time"] = r.u32(); d["flag"] = r.bool()
    return d

@decoder("EffectPackageIIR")                # reader 0x640590: id32 target, u32 effect, 2 strings, f32, bool
def _effect(r):
    return {"target": r.id32(), "effect": r.u32(), "str1": r.str(), "str2": r.str(),
            "value": r.f32(), "flag": r.bool()}

@decoder("ScryLuaIIR")                      # reader 0x79c090: Lua source, u32 n x (str, str)
def _scrylua(r):
    d = {"lua": r.str()}
    d["vars"] = [(r.str(), r.str()) for _ in range(r.u32())]
    return d

@decoder("MainQuestUpdateIIR_c")            # reader 0x738440 -> 0x739180 (enc count x (u32, u8))
def _mainquest(r):
    d = {"mode": r.u32(), "quest": r.u32(), "tier": r.u32()}
    d["entries"] = [(r.u32(), r.u8()) for _ in range(_enc_count(r, "main quest entries"))]
    d["text"] = r.str(); d["tail"] = [r.u32() for _ in range(3)]
    d["quest_name"] = _ldb_one(LDB_QUEST, d["quest"]); d["task_name"] = _ldb_one(LDB_TASK, d["tier"])   # tier = task id
    return d

@decoder("CharInPlayIIR_t")                 # reader 0x614e20: no body
def _inplay(r): return {}

@decoder("QuestRewardSelectionIIR_c")       # reader 0x7144c0: reward slot, choice
def _qrsel(r): return {"slot": r.u32(), "choice": r.u32()}

@decoder("CorePendingRewardIIR")            # reader 0x6402a0: u8 mode; 7 = client request
def _core_reward(r):
    mode = r.u8(); d = {"mode": mode}
    if mode == 7: return d
    n = r.u32(); d["count"] = n
    if n: raise Unhandled(f"reward list with {n} items")
    return d

def _item_record(r):                        # 0x539f00: 5 x u32 (templates, level, hash) + 3 keys
    return {"words": [r.u32() for _ in range(5)], "keys": [r.key() for _ in range(3)]}

def _claim_item(r):                         # 0x6b4bd0
    return {"id": r.u32(), "item": _item_record(r), "a": [r.u32() for _ in range(4)], "time": r.u64(),
            "b": [r.u32() for _ in range(2)], "text": r.str()}

@decoder("CoreClaimIIR")                    # reader 0x63fca0: u8 mode, then per mode
def _core_claim(r):
    mode = r.u8(); d = {"mode": mode}
    if mode in (1, 8):   d["items"] = [_claim_item(r) for _ in range(r.u32())]
    elif mode in (2, 3): d["value"] = r.u32()
    elif mode == 5:      d["item"] = _claim_item(r)
    ids = [it["item"]["words"][0] for it in d.get("items", [])] + ([d["item"]["item"]["words"][0]] if "item" in d else [])
    if ids: d["item_names"] = _ldb_names(LDB_ITEM, ids)
    return d

# ---- GameActionListIIR_t ----------------------------------------------------
# reader 0x6e49d0 -> list 0x6e8900 (enc count) -> GameActionData 0x6f4890. Per-type stat schema rebuilt from the
# client's static initializers (tools/gameaction_schema.py -> protocol/gameaction_schemas.json).
_GA_SCHEMA = {}
_p = os.path.join(PROJ, "protocol", "gameaction_schemas.json")
if os.path.exists(_p):
    _GA_SCHEMA = {int(k): v for k, v in json.load(open(_p)).items()}

def _game_action(r):
    d = {"type": r.u32(), "u": r.u32()}
    ver = r.u32()
    if ver != 4: raise ValueError(f"GameActionData version {ver}")
    d["entries"] = [[r.u32() for _ in range(3)] for _ in range(r.u32())]
    d["fixed"] = [r.u32() for _ in range(4)]            # stats 0x2d5, 0x2d6, 0x2f2, 0x2f5
    schema = _GA_SCHEMA.get(d["type"])
    if schema is None: raise Unhandled(f"game action type {d['type']:#x} has no schema")
    d["stats"] = [(s["kind"], r.str() if s["string"] else r.u32()) for s in schema]
    return d

@decoder("GameActionListIIR_t")
def _gal(r):
    n = _enc_count(r, "game actions")
    return {"actions": [_game_action(r) for _ in range(n)], "flag": r.bool(), "u": r.u32()}

# ---- Knubot (dialogue) --------------------------------------------------------
@decoder("KnubotOpenChatWindowIIR", "KnubotCloseChatWindowIIR")   # readers 0x793170 / 0x7935a0
def _knubot_window(r):
    d = {"u16": r.u16(), "npc": r.id32()}
    if r.o < len(r.b): d["rest"] = r.b[r.o:].hex(); r.o = len(r.b)   # trailing bytes not yet named
    return d

def _knubot_base(r):                         # KnubotBaseIIR_c::ReadSubClass 0x794c80: u16 IIR version (must be 1), ID32 npc
    v = r.u16()
    if v != 1: raise ValueError(f"KnubotBaseIIR_c version {v} (the reader expects 1)")
    return {"version": v, "npc": r.id32()}

@decoder("KnubotAnswerIIR")                  # reader 0x793a70 / writer 0x793aa0 (client -> server): base, u32 answer
def _knubot_answer(r):
    d = _knubot_base(r); d["answer"] = r.u32()
    return d

@decoder("KnubotAppendTextIIR")              # reader 0x792a90 / writer 0x792bc0: base, u32 text type, string, bool, 4 x u32
def _knubot_append_text(r):                  # (the writer always writes the bool and the four u32; layout from the writer)
    d = _knubot_base(r); d["text_type"] = r.u32(); d["text"] = r.str(); d["flag"] = r.bool()
    d["values"] = [r.u32() for _ in range(4)]
    return d

@decoder("KnubotAnswerListIIR")              # reader 0x791ee0
def _knubot_answers(r):
    d = {"u16": r.u16(), "npc": r.id32()}
    n = r.u32(); d["answers"] = [r.str() for _ in range(n)]
    return d

# ---- QuestFullUpdateIIR (0x737f30 -> Quest::Read 0x73c830) --------------------
def _qitem(r):
    return {"owner": r.u32(), "tier": r.u32(), "item": (r.u32(), r.u32()), "key": r.key(),
            "item2": (r.u32(), r.u32()), "key2": r.key(), "x": r.u32(), "y": r.u32()}
def _qgoal_full(r):
    ver, gtype = r.u32(), r.u32()
    head = [r.u32() for _ in range(7)]
    pairs = [(r.u32(), r.u32()) for _ in range(3)]
    raw = r.b[r.o:r.o + 24]; r.o += 24
    marker = [round(struct.unpack_from(">f", raw, 4 * i)[0], 2) for i in range(6)]
    flags = [r.bool() for _ in range(3)]
    return {"version": ver, "type": gtype, "tier": head[1], "goal": head[2], "head": head, "pairs": pairs,
            "marker": marker, "flags": flags, "text": r.str(), "target": r.str(), "tail": [r.u32() for _ in range(3)],
            "task_name": _ldb_one(LDB_TASK, head[1]), "goal_text": _ldb_one(LDB_GOAL, head[2])}   # tier = task id
def _quest_record(r):                       # Quest::Read 0x73c830
    d = {"quest_version": r.u32(), "head": [r.u32() for _ in range(8)],
         "region": r.id32(), "superregion": r.id32(), "misc": (r.u32(), r.u32(), r.u64(), r.u32())}
    l1 = [_qitem(r) for _ in range(r.u32())]; l2 = [_qitem(r) for _ in range(r.u32())]
    d["misc2"] = (r.u32(), r.u64())
    l3 = [_qitem(r) for _ in range(r.u32())]; l4 = [_qitem(r) for _ in range(r.u32())]
    d["item_lists"] = [l1, l2, l3, l4]   # name partly supported: the records carry RDB 1000620 item templates; the lists' role is unverified (claims audit, HISTORY.md line 1352)
    d["goals"] = [_qgoal_full(r) for _ in range(r.u32())]
    # head[6] = quest id (LDB 50300); head[0] and head[7] are task ids (LDB 50301)
    d["quest_name"] = _ldb_one(LDB_QUEST, d["head"][6])
    d["task_names"] = _ldb_names(LDB_TASK, [d["head"][0], d["head"][7]])
    return d

@decoder("QuestFullUpdateIIR")
def _quest_full(r):
    d = {"iir_version": r.u32(), "owner": r.u32()}
    d.update(_quest_record(r))
    d["end_flag"] = r.bool()   # name unverified: the trailing bool's meaning has no source (claims audit, HISTORY.md line 1352)
    return d

# ---- protobuf-wrapped IIRs (generic reader 0x15563f0) -------------------------
_PROTO = None
def _proto_setup():
    global _PROTO
    if _PROTO is not None: return _PROTO
    try:
        import pefile
        from google.protobuf import descriptor_pb2 as d2, descriptor_pool, message_factory, json_format
    except ImportError:
        _PROTO = {}; return _PROTO
    idx = json.load(open(os.path.join(PROJ, "protocol", "protos_index.json")))
    img = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True).get_memory_mapped_image()
    fdps = {n: d2.FileDescriptorProto.FromString(bytes(img[int(v["blob"], 16) - 0x400000:int(v["blob"], 16) - 0x400000 + v["size"]]))
            for n, v in idx.items()}
    pool, done = descriptor_pool.DescriptorPool(), set()
    def add(n):
        if n in done: return
        for dep in fdps[n].dependency: add(dep)
        pool.Add(fdps[n]); done.add(n)
    for n in fdps: add(n)
    def norm(s): return re.sub(r"^Proto|Proto$|IIR(Proto)?$|_[ct]$", "", s).replace("IIR", "").lower()
    msgs = {norm(m.name): pool.FindMessageTypeByName(m.name) for f in fdps.values() for m in f.message_type}
    _PROTO = {"msgs": msgs, "norm": norm, "mf": message_factory, "jf": json_format}
    return _PROTO

def _proto_decode(cls, r):
    p = _proto_setup()
    if not p: return None
    desc = p["msgs"].get(p["norm"](cls))
    if desc is None: return None
    n = r.u32(); raw = r.b[r.o:r.o + n]; r.o += n
    m = p["mf"].GetMessageClass(desc)(); m.ParseFromString(raw)
    if m.ByteSize() != len(raw):
        raise ValueError(f"proto size {m.ByteSize()} != {len(raw)}")
    return {"proto": desc.full_name, "msg": p["jf"].MessageToDict(m, preserving_proto_field_name=True)}

# ---- teleport, name and spellbook IIRs (readers read 2026-11-10; no naming strings: fields by object offset) ----
# The serialized sub-objects at +0x2c / +0x48 are ProtoSerializedBase (vtable 0x18728a0 stored by the constructors
# 0x52e730 / 0x537f80): u32 length + bytes (0x899a50); which protobuf message they hold is not known, so kept raw.
def _raw(r):
    v = _blob(r); return v.hex() if len(v) <= 64 else f"<{len(v)} bytes>"

@decoder("BankIIR_t")                                   # read 0x630860 -> 0x61eca0 (2026-11-10)
def _bank(r):
    # 0x61eca0 stores ProtoInventoryGame's vtable, then reads u32 length + bytes (0x899a50) into it
    n = r.u32(); raw = bytes(r.b[r.o:r.o + n]); r.o += n
    if len(raw) != n: raise ValueError("truncated")
    p = _proto_setup()
    if not p: return {"inventory": f"<{n} bytes>"}
    desc = next(d for d in p["msgs"].values() if d.name == "ProtoInventoryGame")
    m = p["mf"].GetMessageClass(desc)(); m.ParseFromString(raw)
    if m.ByteSize() != n: raise ValueError("protobuf size")
    return {"inventory": p["jf"].MessageToDict(m, preserving_proto_field_name=True)}

@decoder("IntendedTeleportIIR_c")                       # read 0x52e7b0
def _intended_teleport(r):
    # +0x2c stays raw (user, 2026-11-10): every captured blob parses exactly as PlayfieldProxyData, but no client code
    # reads the field (apply 0x52e890 uses only +0x38/+0x39), so the type is a data fit, not code evidence.
    return {"proto_2c": _raw(r), "b38": r.bool(), "b39": r.bool()}

@decoder("n3TeleportIIR_t")                             # read 0x538370
def _n3_teleport(r):
    d = {f"u{o:x}": r.u32() for o in range(0x2c, 0x48, 4)}   # +0x2c .. +0x44
    # +0x48 is PlayfieldProxyData (2026-11-10): the apply 0x5380e0 and SimpleChar_t slot 14 (0x999600, called with
    # this+0x48) read the parsed message's field at +8 with the fallback DAT_02488314, which 0x461d40
    # (PlayfieldProxyData.pb.cc) sets to the PlayfieldProxyData default instance.
    n = r.u32(); raw = bytes(r.b[r.o:r.o + n]); r.o += n
    if len(raw) != n: raise ValueError("truncated")
    p = _proto_setup()
    if p:
        m = p["mf"].GetMessageClass(next(x for x in p["msgs"].values() if x.name == "PlayfieldProxyData"))()
        m.ParseFromString(raw)
        if m.ByteSize() != n: raise ValueError("protobuf size")
        d["playfield_48"] = p["jf"].MessageToDict(m, preserving_proto_field_name=True)
    else:
        d["playfield_48"] = f"<{n} bytes>"
    d["u54"] = r.u32(); d["u58"] = r.u32()
    d["stream_5c"] = _raw(r)                            # BinaryStream copy 0x899720: u32 length + bytes
    d["b78"] = r.bool()
    return d

@decoder("SetNameIIR_t")                                # read 0x63eeb0
def _set_name(r):
    return {"u48": r.u32(), "b4c": r.bool(), "b4d": r.bool(), "name": r.str()}   # string reader 0x458470

@decoder("SpellBookIIR_t")                              # read 0x6309d0 -> 0x622720 (as in FullPlayerCharacterIIR)
def _spellbook_iir(r):
    sb = [(r.u32(), r.u32(), r.u32()) for _ in range(_enc_count(r, "spellbook"))]
    return {"spellbook": sb, "names": {"spellbook": _ldb_names(LDB_ABILITY, [s[0] for s in sb])}}

# ---- PlayfieldFIIR_t (read 0x725570 -> base 0xea4c50) ----------------------------
@decoder("PlayfieldFIIR_t")
def _playfield(r):
    p = _proto_setup()
    d = {"position": r.vec3()}
    n = r.u32(); raw = r.b[r.o:r.o + n]; r.o += n          # 0x899a50: PlayfieldProxyData protobuf
    if p:
        m = p["mf"].GetMessageClass(p["msgs"]["playfieldproxydata"])(); m.ParseFromString(raw)
        if m.ByteSize() != n: raise ValueError(f"proto size {m.ByteSize()} != {n}")
        d["proxy"] = p["jf"].MessageToDict(m, preserving_proto_field_name=True)
    else:
        d["proxy_hex"] = raw.hex()
    d["u"] = r.u32()
    d["blob"] = _blob(r).hex()                              # 0x899720: u32 len + bytes
    d["values"] = [r.u32() for _ in range(4)]               # derived class: +0x68..+0x74
    # Activate (0x725240) copies values[0], [1], [3] into the n3Playfield at +0x17c, +0x180, +0x1a4 (readers not found
    # yet); values[2] is a PvP ruleset id (0 = none; looked up by 0x7337a0, PlayfieldPvPData_c)
    d["pvp_ruleset"] = d["values"][2]
    inst = (d.get("proxy") or {}).get("model_id", {}).get("instance")
    if inst is not None: d["playfield_name"] = _ldb_names(LDB_PLAYFIELD, [inst]).get(inst)
    return d

# Enums.Token (from the UI enum registration in 0xf4b850); 103-108 occur in captures but are not in the UI enum
_TOKEN_NAMES = {0: "InvalidToken", 1: "Anima_Point", 2: "Skill_Point", 3: "Prowess_Point", 10: "Cash",
                20: "Coupon_Barbershop", 21: "Coupon_PlasticSurgery", 50: "DLC_Token", 51: "Scenario_Token",
                52: "Agartha_Token1", 53: "Agartha_Token2", 54: "GoldenWeek_Token", 70: "CashShop_Token",
                90: "Major_Anima_Fragment", 91: "Minor_Anima_Fragment", 100: "Solomon_Island_Token",
                101: "Egypt_Token", 102: "Transylvania_Token", 112: "Tokyo_Token", 150: "Apocalypse_Token",
                200: "Heroic_Token", 201: "Gold_Bullion_Token"}
# Full token table from the client's data (RDB type 1000520; tools/token_table.py -> protocol/token_names.json):
# internal names for all 33 tokens (incl. 103-115 AEGIS tokens) and display names from the LDB.
_TOKEN_DISPLAY = {}
_p = os.path.join(PROJ, "protocol", "token_names.json")
if os.path.exists(_p):
    for _k, _v in json.load(open(_p, encoding="utf-8")).items():
        _TOKEN_NAMES[int(_k)] = _v["name"]
        if _v.get("display"): _TOKEN_DISPLAY[int(_k)] = _v["display"]

# ---- FullPlayerCharacterIIR (read 0xf32060) -------------------------------------
# u32 len + ProtoFullCharacterIIR (tags, flags, inventories, journal), then CoreFullPlayerCharacterIIR::ReadSubClass
# (0x631bd0, version 0x17), then the outer reader's lists. Encoded counts are (count+1)*1009.
@decoder("FullPlayerCharacterIIR")
def _full_player(r):
    p = _proto_setup()
    n = r.u32(); raw = r.b[r.o:r.o + n]; r.o += n
    d = {}
    if p:
        m = p["mf"].GetMessageClass(p["msgs"]["fullcharacter"])(); m.ParseFromString(raw)
        if m.ByteSize() != n: raise ValueError(f"proto size {m.ByteSize()} != {n}")
        d["proto"] = p["jf"].MessageToDict(m, preserving_proto_field_name=True)
        has_spellbook = m.has_spellbook
    else:
        d["proto_hex"] = raw.hex(); has_spellbook = True
    ver = r.u32()
    if ver != 0x17: raise Unhandled(f"CoreFullPlayerCharacterIIR version {ver:#x}")
    d["quests"] = [{"owner": r.u32(), **_quest_record(r)} for _ in range(r.u32())]             # 0x73e900
    d["quest_ids"] = [r.u32() for _ in range(_enc_count(r, "quest ids"))]                     # 0x493900
    # quest_states: name partly supported (head[0] resolves as a quest id in LDB 50300, PASSBLOB.md); "state" itself has
    # no source (claims audit, HISTORY.md line 1352)
    d["quest_states"] = [{"head": [r.u32() for _ in range(5)],                                # 0x73eed0
                          "entries": [(r.u32(), r.u8()) for _ in range(r.u32())],
                          "tail": [r.u32() for _ in range(3)]} for _ in range(r.u32())]
    d["pairs_4945e0"] = [(r.u32(), r.u32()) for _ in range(_enc_count(r, "pairs"))]
    d["u32_list"] = [r.u32() for _ in range(r.u32())]
    d["map_6237b0"] = [(r.u32(), r.u8(), [r.u32() for _ in range(5)], r.str())                # 0x6237b0 / 0x6238f0
                       for _ in range(_enc_count(r, "map"))]
    d["pairs_494400"] = [(r.u32(), r.u32()) for _ in range(_enc_count(r, "pairs"))]
    # identity_lists: "IdentityList" occurs once in the exe; that it belongs to the reader 0xe84c70 is not checked in
    # code (claims audit, HISTORY.md line 1352)
    d["identity_lists"] = [[(r.u32(), r.u32()) for _ in range(_enc_count(r, "identity list"))]  # 0xe84c70 x2
                           for _ in range(2)]
    # 0x631bd0 reads the spellbook (0x622720) only when the byte at object+0x109 is set. The proto's has_spellbook is
    # taken as that byte: no static writer of +0x109 was found (2026-11-10), but the one message without the flag (a new
    # character, capture Intros\Illuminati) consumes exactly to the last byte without the list and fails with it.
    d["spellbook"] = [(r.u32(), r.u32(), r.u32()) for _ in range(_enc_count(r, "spellbook"))] if has_spellbook else []
    # token (currency) records: (u8 token id, u64 earned, u64 spent, u64 earned this week). GetTokens = earned - spent
    # (0x68ebc0), GetWeeklyTokens = weekly (0x68f340). Token names: Enums.Token (registration in 0xf4b850).
    d["tokens"] = [{"token": t, "name": _TOKEN_NAMES.get(t), "display": _TOKEN_DISPLAY.get(t), "earned": e, "spent": s,
                    "weekly": w, "balance": e - s if e >= s else 0}
                   for t, e, s, w in [(r.u8(), r.u64(), r.u64(), r.u64()) for _ in range(r.u32())]]
    d["list_493ca0"] = [[r.u32() for _ in range(6)] for _ in range(_enc_count(r, "list"))]     # outer reader
    d["stats_int"] = [(r.u32(), r.u32()) for _ in range(r.u32())]
    d["stats_float"] = [(k, struct.unpack(">f", struct.pack(">I", v))[0]) for k, v in
                        [(r.u32(), r.u32()) for _ in range(r.u32())]]
    # tail list 0xf327b0 (read 2026-11-14, Queue D): count (n+1)*1009, n x (u32, two lists 0xf32e10); each list is
    # count (n+1)*1009, n x (item record 0x539f00, u32 into entry +0x40); entries of 0x44 bytes. No naming strings.
    def _tail_items(): return [{"item": _item_record(r), "u40": r.u32()} for _ in range(_enc_count(r, "tail items"))]
    d["tail_list"] = [{"u": r.u32(), "items_a": _tail_items(), "items_b": _tail_items()}
                      for _ in range(_enc_count(r, "tail list"))]
    d["stat_names"] = _stat_names([s for s, _ in d["stats_int"]], [s for s, _ in d["stats_float"]],
                                  *[[s for s, _ in l] for l in d["identity_lists"]])
    # Meanings found via the game text (LDB): map_6237b0 keys are playfield ids, list_493ca0 is the ability bar
    # (slot 100.., type, ability id), spellbook ids are abilities, quest_states head[0] is the quest id.
    item_ids = [e.get("item", {}).get("item_data", {}).get(k) for inv in d.get("proto", {}).get("inventory", [])
                for e in inv.get("items", []) for k in ("template1", "template3")]
    d["names"] = {
        "playfields": _ldb_names(LDB_PLAYFIELD, [x[0] for x in d["map_6237b0"]]),
        "ability_bar": _ldb_names(LDB_ABILITY, [x[2] for x in d["list_493ca0"]]),
        "spellbook": _ldb_names(LDB_ABILITY, [s[0] for s in d["spellbook"]]),
        "quests": _ldb_names(LDB_QUEST, [q["head"][0] for q in d["quest_states"]]),
        "items": _ldb_names(LDB_ITEM, item_ids),
        "lore_tags": _ldb_names(LDB_LORE, d.get("proto", {}).get("character_tag", [])),
    }
    return d

def decode_passblob(args):
    ln, op, ttype, tinst = struct.unpack_from(">IIII", args, 0)
    cls = class_of(op)
    head = {"class": cls, "opcode": op, "target": (ttype, tinst), "flag": args[16] if len(args) > 16 else None}
    r = R(args[17:])
    fn = DECODERS.get(cls)
    try:
        if fn:
            fields = fn(r)
        else:
            fields = _proto_decode(cls, r)
            if fields is None:
                return head, None, "unhandled"
    except Unhandled as ex:
        return head, {"unhandled": str(ex)}, "unhandled"
    except Exception as ex:
        return head, {"error": str(ex)}, "error"
    return head, fields, ("exact" if r.done() else f"mismatch ({r.o}/{len(r.b)})")
