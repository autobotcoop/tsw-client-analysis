# PassBlob game messages (n3InfoItem / "IIR")

**How to read this file (claims audit, 2026-11-19).** It is a log of updates, newest results not always last. The
current state (project status report of 2026-12-31): 4,205,046 of 4,205,426 PassBlobs in the captures decode exactly.
The other 380 are messages that open or close a dialogue window; their last bytes are not read yet, and until
2026-12-23 they were wrongly counted as exact. Sections marked
*(overtaken)* describe an earlier state. Coverage figures and message counts come from runs of the named tools whose
results were not saved; they are not re-checked.

Most gameplay traffic on the game server is tunnelled through two RPCs:

| Dir | RPC | Endpoint type |
|---|---|---|
| S→C | `GameInterface.PassBlob(b)` (method 0) | `0xb171ce13` |
| C→S | `GameAgent.SignalPassBlob(BinaryStream&)` (method 2) | `0x6c67c147` |

In the Savage Coast capture these carried 13,039 of 14,625 server frames and 2,125 of 3,105 client frames.

## Blob layout (one message per blob in the captures so far)

```
u32 BE  length of the rest
u32 BE  opcode      = hash(class name), see below
u32 BE  target type (50000 character, 51320 dynel, 51321 destructible, 51322 loot bag, 51325 climbing dynel, 0 = global)
u32 BE  target instance
u8      flag        (confirmed: needed for QuestFullUpdateIIR's ReadSubClass to line up)
...     class body, read by the class's ReadSubClass (vtable slot 8)
```

### Finding each class's reader and writer (`tools/iir_index.py` → `iir_index.json`)

Use the MSVC RTTI chain: `.?AVName@@` → TypeDescriptor → CompleteObjectLocator → vtable.
- For n3InfoItem-derived classes, **slot 8 is `ReadSubClass` and slot 9 is `WriteSubClass`**. QuestFullUpdateIIR's slot 8 asserts inside `QuestFullUpdateIIR::ReadSubClass`. This was validated for 35 of the 56 observed classes.
- **Protobuf-wrapped classes** share the generic reader `0x15563f0`; their writer `0x11d1ec0` is an empty function (the client never writes them), folded by the linker into 632 class vtables. Their body is `u32 BE length + protobuf bytes`, and they decode with the recovered schemas (`tools/proto_iir.py`; the class is matched to its message by name). Confirmed to parse exactly to the byte for `JournalUpdateIIR`, `NPCMapIndicatorIIR`, `QuestRewardUpdateIIR` and `ScryScriptIIR_c`. Others in this group: AttackResultIIR, NPCInCombatUpdateIIR, FullPlayerCharacterIIR. When no message carries the class's name, the constructor names it: it stores the message's vtable at +0x1c, which slot 7 (`0x52d6a0`) returns. Example: `UpdateInventoryIIR_t` (constructor `0x635c50`) holds a `ProtoInventoryGame` (2026-11-10).
- The remaining classes have deeper hierarchies, so their read/write are at other slots and must be checked one at a time.

### General decoder (`tools/tsw_decoders.py`)

`decode_passblob(args)` returns the class, the decoded fields and a status. A message counts as decoded only if the decoder consumes its body **exactly**.
- `tools/pb_coverage.py <passblobs.jsonl>` reports coverage per class.
- `tools/timeline.py <capture> --decode [--json out.jsonl]` decodes a capture end to end.

**Coverage on the Savage Coast capture: 10,231 of 15,164 PassBlobs (67.5%) decode exactly, with 0 mismatches and 0 errors.**

| Decoded exactly (every instance) | Reader |
|---|---|
| `CharDCMoveIIR_t` 3,766: flag-driven movement (pos, vectors, mode, …) | 0x63e530 |
| `MagicBuffIIR_c` 3,750: spell (BuffTemplate), mode (0 add / 1 remove / 2 update), caster; add: counter, counter_type, remaining_time, flag1, flag2, block (7 x u32), casting_level, time (u64); update: counter, counter_type, remaining_time, casting_level, counter_time_left; remove: flag. Names from the client's own log in the apply method 0x636450 ("BuffTemplate / CasterID / CastingLevel / Counter / CounterType / CounterTimeLeft") and CoreMagicHolder::UpdateBuff 0x67c080 ("remaining time"); times in 1/100 s. flag1, flag2, block and time go to CoreMagicHolder::ActivateBuff 0x67b570 without names | 0x636120, 0x6f2bc0 |
| `n3ToClientQuitIIR_t` 1,089 (object leaves view; u32 = playfield) | 0x535a30 |
| `AttackResultIIR` 585, `NPCInCombatUpdateIIR` 57, `NPCMapIndicatorIIR` 42, `JournalUpdateIIR` 6, `QuestRewardUpdateIIR` 2, `ScryScriptIIR_c` 1 | protobuf |
| `StatUpdateIIR_c` 289 (stat lists) | 0x634980 |
| `LookAtIIR_t` 176, `StatIIR_t` 156, `SetPosIIR_c` 61, `GroundEffectIIR_t` 61, `ThreatLevelIIR_c` 60, `HateListUpdateIIR` 48, `n3ToClientFadeIIR_t` 34, `QuestGoalIIR` 27, `QuestIIR_c` 12 | see the decoder comments |
| `QuestFullUpdateIIR` 6, `KnubotAnswerListIIR` / `Open` / `Close` | see above |

**Update: `BehaviorControlCenterIIR_c` is now decoded. 3,308 of 3,320 instances across the four Savage Coast captures decode exactly, and coverage is 73–81% per capture with 0 mismatches.**
- Layout: `u8 phase`. Phases 2/3/4/5/7/10/15/16/18/19 carry a command (phase 14 adds a `u32` first; phases 11/12 carry just a `u32`; 6/8/9/13/17 carry nothing). A command is `u32 command_class_id`, then `u32 length + CommandMessage` protobuf, then the class-specific fields read by vtable slot 36.
- The class map is in `protocol/bcc_commands.json` (`tools/cmd_classes.py`): 29 classes, e.g. 1 Transition, 4 Magic:Attack (`MagicCommand_c`), 5 Emote, 7 BccAction, 9 Equip, 14 UseItem, 18 UseDynel, 36 Climbing, 42 ObjectInteraction, 49 Crafting, 50 Fast travel. Registrations are at 0x60fb60 and 0x9b8740 (name, id, factory).
- Decoded so far: the empty-read classes, Transition, Magic:Attack (`u64 spell, u8, [vec3], 3×u32, 4×bool, 3×u32, u32 flag, [7×u32]`), UseDynel, UseCharacter, Climbing and Cycle Weapons. ObjectInteraction (with strings) is still unhandled.

**`MoveTaskIIR_c` (not decoded yet):** *(overtaken: decoded, see the next update)*
- Layout so far: `bool, vec3, u8 task_type`, then the task, read by vtable +0x3c.
- Task factory table `DAT_024d42c4` (types are in `protocol/movetask_types.json`): 0 Wait, 1 Path, 4 List, 8 Track, 12 ParameterizedBallistic, etc. Only types 4, 8, 1 and 12 appear in the captures.
- A first guess at the WaitMoveTask base layout failed, so the decoder is disabled; see the note in `tools/tsw_decoders.py`.

**Update: `MoveTaskIIR_c` is now decoded. 1,733 of 1,821 instances are exact, and coverage is 80–88% per capture.**
Task types (`u8`, factory table `DAT_024d42c4`):
- Wait: `u8 flags`, plus 2 floats if `!(flags & 1)`.
- List: wait base, `u8 current`, `u8 count`, then count × task (recursive).
- Path: wait base, `u16 flags`, `u32` if `0x10`, `u32` if `0x20`, then either a `(u16, u16)` reference (if `flags & 1`) or `u32 n` + n × vec3, then a 14-byte tail (`0x817760`).
- Track: `id32 target, bool, 2 × u32, bool` (no wait base).
- Rotate: vec3, quaternion, 2 bools. Jump: `u8`. Animated: `str`.
- Ballistic (12) and ActiveDodge (14) are still unhandled.

**Update: `EffectPackageIIR` is decoded (all exact).** Reader `0x640590`: `id32` target (type 50000 = character, 51320 = another dynel type, or 0), `u32` effect package ID, two strings (stage names such as `"charge"` and `"execute"`, often empty), `f32` (for example 0.625 for `"charge"`), `bool`. The earlier attempt missed the second string.

**Update: field meanings.**

*Stat names.* `tools/stat_names.py` extracts the client's stat table into `protocol/stat_names.json`: **1,956 stats**. It reads every static stat object (`push "Name"; mov [obj], id; call 0x9838c0`) plus the UI enum registration `stats::e_<Name>` (`0xf4b850`); 68 of the 72 UI-enum entries agree with the static table. The decoders add a `stat_names` map next to the raw ids in `StatIIR_t`, `StatUpdateIIR_c` and `FullPlayerCharacterIIR`. In the captures this names 88% of `StatUpdate`/`Stat` stat occurrences, 104/107 integer and 93/97 float stats in `FullPlayerCharacterIIR`, and 65/68 entries of its two IdentityLists (e_Health, e_XP, e_Level, …). The 12-entry list, the counters and the 224-entry table in `FullPlayerCharacterIIR` are *not* stat lists: their keys only coincide with stat ids by accident.

*Spawn field meanings* (`SimpleCharFullUpdateIIR_t`). The apply method `0x9a9950` writes the message's members into the character as stats. It is a method of the class's **secondary** vtable: the RTTI locator at `0x19f8410` (also `SimpleCharFullUpdateIIR_t`) puts that base at object offset **0x1c**, so member offset = apply offset + 0x1c. (An earlier version of these notes assumed 0x20, which shifted every name by one field.) The mapping is checked against stat values the server sends separately for the same characters: `Demeanor` 2/2 (including the unusual value 80), `RankTag` 8/8, `SelectedTag` 8/8, `BloodParticle` 21/21. The decoder outputs a `named` map:

| Field | Stat | Observed |
|---|---|---|
| `head[0]` | `e_ActiveWeapon`: the active wear slot (`Enums`: 6 `e_Wear_First_WeaponSlot`, 8 `e_Wear_Second_WeaponSlot`, 20 `e_Wear_Aux_WeaponSlot`) | 6 for every NPC; 8 for the player, 20 in one capture (auxiliary weapon out) |
| `head[1]` | `e_Demeanor` | 0, sometimes 80 |
| `head[2]` | `e_EncounterType` | 0 or 1 (UI: Enums.EncounterType Solo / SmallGroup / Group / Raid) |
| `head[3]` | `e_Band` | 0–10, the monster band shown on nametags |
| `head[4]` | `e_CharVisualRadius` | 0 |
| string (formerly labelled `name`) | `e_SpawnAnimationOverride` | empty, `"spawn_idle"`, `"shutdown_idle"`; **not** the character name (names come from the CoreCharacterIIR protobuf) |
| `head2[0]` | `e_GradeType` | 0 Normal, 1 Swarm, 2 Elite: the UI's own constants (`Nametag.as` `GRADE_NORMAL`/`GRADE_SWARM`/`GRADE_ELITE`; TargetInfo shows the `MT_Swarm`/`MT_Elite` icons). In the captures: 692 Normal (players and non-combat NPCs), 1,536 Swarm, 19 Elite. Decoded as `GradeTypeName` |
| `head2[1]` | `e_RankTag` | a lore node (LDB 55701): for the player "The Dissolution", "Earn this secret society rank" |
| `head2[2]` | `e_SelectedTag` | the chosen title, a lore node (`Nametag.as` shows it): "Pandemonist" for the player |
| `flag1` | `e_DisableTargetDecal` | |
| `list1` | applied with `0x492340` | |
| `stats[0..15]` | current / absolute / percent Blue, Pink and Red shields, `e_PlayerAegisShieldType/Strength/Heal/StrengthMax`, `e_IsANightmareMob`, `e_ColorCodedDamageType`, `e_AegisPowerRank` | all 0 in Savage Coast (Aegis content came later) |
| `flag2` | copied as a byte into the character (`+0x420` sub-object, `+0xe0`) | |
| `tail_a[0]` / `tail_a[1]` | `e_ZebraFactor` / `e_BloodParticle` | blood particle -1 or an effect id |

- `e_PlayerFaction` is **not** in this block. The server sends it as a separate stat update: 1 for the player in every capture, and the UI defines 1 = `e_FactionDragon`, 2 = `e_FactionTemplar`, 3 = `e_FactionIlluminati`.
- In these captures every other character is an NPC (each carries `npc_stats`), so values for other players could not be observed.
*The local player's 876-entry `0x632d30` list* is the player's **owned feats** (ability-wheel purchases). This is confirmed from the game text: all 876 ids have names in LDB category 50220 (feat names) and descriptions in 50221 ("Teaches the … passive ability."). None is an owned inventory item. The feat handler `0x655020` uses the same container type.

*Names from the game text (LDB).* The decoders look ids up in the local LDB extract (`protocol/ldb/ldb_en.tsv`, not in git) and add names next to the raw ids. Categories:

| LDB category | Content | Used for |
|---|---|---|
| 50200 | item names (by template id) | inventories in `FullPlayerCharacterIIR`, `CoreClaimIIR` claim items |
| 50210 | ability names | `FullPlayerCharacterIIR` SpellBook (546/546 named) and the ability bar |
| 50220 / 50221 | feat names / descriptions | the spawn's feat list (876/876) |
| 50300 | quest names (by quest id) | `FullPlayerCharacterIIR` per-quest state list (`head[0]` = quest id) |
| 50301 / 50303 | task text | the 20 `quest_ids` are the quests' current task ids |
| 52000 | playfield names | `PlayfieldFIIR_t` (3040 = The Savage Coast; Kingsmouth Town in another capture), and the 224-entry `map_6237b0`, whose keys are playfield ids (213/224 named), so it is a per-playfield table |
| 55701 / 55700 | lore node names / text | `character_tag` (lore and unlock tags, 1081/1772 named), the spawn's `RankTag` (`head2[1]`, secret-society rank) and `SelectedTag` (`head2[2]`, chosen title) |
| 615 | stat display names | (stat ids; the code names come from `stat_names.json`) |

*Tokens (currencies).* `FullPlayerCharacterIIR`'s `(u8, u64, u64, u64)` list is the character's tokens: (token id, total earned, total spent, earned this week). The UI's `Character.GetTokens(id)` returns earned − spent (`0x68ebc0` reads the record's `+0x18` − `+0x20`), and `GetWeeklyTokens(id)` returns the weekly figure (`+0x28`, used for weekly caps). Token ids are `Enums.Token`, registered in `0xf4b850` (e.g. 1 Anima_Point = Ability Points, 2 Skill_Point, 3 Prowess_Point, 10 Cash = Pax Romana, 20/21 barbershop / plastic-surgery coupons, 50 DLC_Token, 70 CashShop_Token, 90/91 Major/Minor Anima Fragment, 100–102 Solomon Island / Egypt / Transylvania, 112 Tokyo, 150 Apocalypse, 200 Heroic, 201 Gold Bullion). The full list (33 tokens) is the client's token table, RDB type 1000520 (`tools/token_table.py` -> `protocol/token_names.json`): per token an internal name, LDB name/description keys and cap tweak names. Ids 103–115 are AEGIS tokens (`Aegis_Pink/Blue/Red/Gold_Token1/2`, `Aegis_*_Shield_Token`; display text is a placeholder, "Basic token"), and the display names correct some enum names: 90/91 = Black/White Mark of Venice, 200 = Black Bullion, 201 = Mark of the Pantheon (weekly-capped), 70 = Lucky Coin, 51 = Aureus of Initiation, 112 = Sequin of Sunrise, 150 = Mayan K'in. LDB category 10028 ("Tokens") holds the display names (numeric keys 1, 2, 3, 50 directly; others under hashed string keys). The decoder outputs `tokens` with `name`, `earned`, `spent`, `weekly` and `balance`.

*Combat and quest messages* (names added as `spell_name`, `quest_name`, `task_name`, `goal_text`). Only mappings where large ids match consistently are used; small ids such as 27 coincide with unrelated text (27 = "Health", 2–12 = month names):

| Field | LDB | Named in the captures |
|---|---|---|
| `MagicBuffIIR_c.spell` | 50210 | 6,241 / 6,241 |
| `ChainSpellIIR_t.spell` | 50210 | 15 / 15 |
| `AreaFormulaIIR_t.formula` (it is a spell id) | 50210 | 225 / 225 |
| `CombatLogIIR` entry column 1 | 50210 | all |
| `MainQuestUpdateIIR_c.quest` / `.tier` (a task id) | 50300 / 50301 | 8/8 quests; 4/8 tasks (the rest carry no task) |
| `QuestFullUpdateIIR` `head[6]` (quest), `head[0]`/`head[7]` (tasks), goal `head[1]` (task) and `goal` | 50300 / 50301 / 50304 | all |
| `QuestGoalIIR.tier` (a task id) / `.goal` | 50301 / 50304 | 44 / 44 |
| `QuestIIR_c.values[2]` (a task id) | 50301 | 22 / 22 |

The fields labelled "tier" in the quest decoders are therefore task ids.

With this, `FullPlayerCharacterIIR`'s 12-entry `list_493ca0` is the **ability bar**: (slot 100–111, type 2, ability id), with ability names from 50210. Its 16 `counters` are the **token (currency) records**, decoded as `tokens` (see below).

**Update: ActiveDodge move task decoded; every PassBlob in all eight captures now decodes exactly (37,145 of 37,145, 0 mismatches).** `ActiveDodgeMoveTask` (type 14, read `0x81de50`) is a `PathMoveTask` (`0x81c040`) followed by one `u32`. Its bits read as the float 8.0 in the sample, possibly a speed. The one sample is a List task: a dodge path between two points about 6 m apart, then a Wait.

**Update: the player's own `SimpleCharFullUpdateIIR_t` is decoded (all spawns exact).** The four trailing containers that are empty for other characters now decode:
- `0x632d30`: enc list of (`u32` id, `u8`). For the main character 876 entries (11 or 14 for the other character's captures). Checked by `tools/check_632d30.py` (2026-11-19, five captures): all 876 ids are feat names in LDB 50220, none is an item name in LDB 50200, all 876 are also "Item Data" (1000620) entries of the RDB index, and every `u8` is 0. So it is the owned-feats list described above; the earlier reading "probably an unlocked-items list (the wardrobe)" is withdrawn.
- `0xf1b340`: enc list of (`3×u32`, `u8`) (`0xf17d70`), empty in all samples.
- `0x494400`: enc list of (`u32`, `u32`), 2 entries for the local player.
- `0xf1b3d0`: enc list of (`u32`, `u32`), empty in all samples.

**Update: `CoreClaimIIR` is decoded (all instances exact).** Reader `0x63fca0`: `u8 mode`, then
- mode 1 or 8: `u32 n` × claim item
- mode 2 or 3: `u32`
- mode 5: one claim item
- other modes (7 = client request): nothing

Claim item (`0x6b4bd0`): `u32 id`, item record, `4×u32`, `u64`, `2×u32`, `str` (non-empty if it is a gift; the client then labels it "GiftFromCharacter"). Item record (`0x539f00`): `5×u32` (template1, template2, template3, level, hash) + three 16-byte keys, the binary form of `ProtoAcgItem`. The 10 claim items in the captures all use plain "Item Data" (type 1000620) templates.

**Update: `PlayfieldFIIR_t` is decoded (8 of 8 exact).** Sent on zone entry. Reader `0x725570` → base `0xea4c50`: `vec3` spawn position, `u32 len` + `PlayfieldProxyData` protobuf (dimension, `model_id` = playfield type 51100 / instance 3040 = Savage Coast, group, sub-group, instance alias, running instance), `u32`, a `u32 len` + bytes blob (`0x899720`), then `4×u32` from the derived class (samples: −1, −1, 0, `0x01c01100`). The class is the faction/PvP-capable playfield update (source `iir\playfieldFIIR.cpp`, next to the PvP/minigame playfield factory). Its Activate (`0x725240`) copies the 1st, 2nd and 4th value into the game-level `Playfield` (the object its asserts call "pcAPF" / "Playfield exists", fetched by `0x590e80`; not the `n3Playfield`) at `+0x17c`, `+0x180` and `+0x1a4`. The 4th value is a **bit mask** (`0x01c01100` = bits 8, 12, 22, 23, 24) read bit by bit: bit 22 by `0x9ae250` (with stat 2000695, called from `ClientHolder` slot 4) and `0xe8e0c0` (shows text 100 when the bit is clear); bits 23/24 by `0x998cb0` (chosen by a value 2/3 from `0xea3f50`; only caller `SimpleChar_t` slot 148, whose strings include "EquipStyle", so they affect equipment display); a selectable bit by `0x5e8960`. `+0x180` bit 8 is tested by `Playfield` slot 21 (`0x71e450`). No reader of `+0x17c` was found. None of these carries a naming string, so the bits are not named. The 3rd is a **PvP ruleset id** (0 = none; resolved by `0x7337a0`, "PlayfieldPvPData_c ... non-existing PvP ruleset"). The decoder outputs it as `pvp_ruleset`. The protobuf was identified as the only recovered schema that parses every instance exactly with no unknown fields.

**Update: `FullPlayerCharacterIIR` is decoded (8 of 8 instances exact, about 288 KB each).** This is the player's full state, sent once on login or zoning. Reader `0xf32060`; layout in order:

| Part | Reader | Contents (in the sample) |
|---|---|---|
| `u32 len` + `ProtoFullCharacterIIR` | protobuf | character tags, expansion/subscription flags, 7 inventories (bags, equipped, bank, …) with full item records, buyback count, journal, tag timestamps (about 89% of the bytes) |
| `u32` version = `0x17` | `0x631bd0` (`CoreFullPlayerCharacterIIR::ReadSubClass`) | |
| `u32 n` × (`u32` owner + quest record) | `0x73e900` → `Quest::Read 0x73c830` | active quests with goals (20); same record as `QuestFullUpdateIIR` |
| enc list of `u32` | `0x493900` | the active quest IDs |
| `u32 n` × (`5×u32`, `u32 m` × (`u32`, `u8`), `3×u32`) | `0x73eed0` | per-quest state; the second word is a 4-letter quest code such as `2JAG` |
| enc list of (`u32`, `u32`) | `0x4945e0` | 0–2 entries |
| `u32 n` × `u32` | inline | empty in all samples |
| enc list of (`u32` key, `u8`, `5×u32`, `str`) | `0x6237b0` / `0x6238f0` | 224 entries |
| enc list of (`u32`, `u32`) | `0x494400` | empty in all samples |
| 2 × enc list of (`u32`, `u32`) | `0xe84c70` IdentityList | (stat, value) pairs (18 and 51) |
| enc list of (`u32` ability, `u32` slot or −1, `u32` type) | `0x622720` SpellBook (only if `has_spellbook`) | 546 abilities |
| `u32 n` × (`u8` token, `u64` earned, `u64` spent, `u64` earned this week) | inline | 16 **token (currency) balances**; balance = earned − spent (`GetTokens` `0x68ebc0`), weekly = `GetWeeklyTokens` (`0x68f340`) |
| enc list of `6×u32` | `0x493ca0` | 12 entries, e.g. (100, 2, id, 0, 0, 0) |
| `u32 n` × (`u32` stat, `u32` value) | `0xf32060` | integer stats (107) |
| `u32 n` × (`u32` stat, `f32` value) | `0xf32060` | float stats (97) |
| enc list | `0xf327b0` | always empty so far (decoder raises "unhandled" if not) |

**Update (last percent): 26,490 of 26,510 PassBlobs (99.92%) across the four Savage Coast captures decode exactly, with 0 mismatches.**

Added decoders:
- Stop, AreaFormula, LockedToChanged / NewAllowedLooter / NewCurrentLooter, Destructible / Climbing / LootBag full updates (object-spawn base + extra fields), and VisualChange (types 0–12).
- Move tasks GroundAlign, Ballistic and ParameterizedBallistic.
- Regen, ChainSpell, CombatLog, LootRemoveItems, UpdateSimpleDynel, FormatFeedback, GameTime, CharacterAction, AutoToggleCombat, QuestCooldown, ScryLua (embedded Lua source), CharInPlay, QuestRewardSelection, CorePendingReward / CoreClaim requests, MainQuestUpdate, and the BCC ObjectInteraction command.
- **GameActionListIIR_t.** Each `GameActionData` is `u32 type, u32, u32 version(4), u32 m × (3×u32), 4×u32` followed by per-type stat fields. The per-type schema (stat kinds; stat `0x4d9`/`0x4da` = string, otherwise `u32`) is filled at startup. `tools/gameaction_schema.py` rebuilds it by stepping the static initializers with capstone and tracking register constants (both the CALL 0x705280 style and the fully inlined style), giving 259 types in `protocol/gameaction_schemas.json`.

*(Overtaken: all of the following are decoded in the later updates above.)* The 20 still unhandled are mostly once-per-session data for the player's own character:
- `PlayfieldFIIR_t`, the player's own `SimpleCharFullUpdateIIR_t`, `FullPlayerCharacterIIR` (287 KB) and a `CoreClaimIIR` reply with items (4 each)
- `EffectPackageIIR` (3; the trace layout leaves 2–8 bytes)
- one ActiveDodge move task

`tools/remaining.py` lists what is left.

**Earlier update: the character and object spawns are decoded. Coverage is now 95.3% / 96.4% / 95.2% / 92.8% on the four captures, still with 0 mismatches.**

`SimpleCharFullUpdateIIR_t`: 1,345 of 1,349 exact.
- Several containers in its tail encode their count as **(count + 1) × 1009** (checked with `value % 1009 == 0` in `0xf1b1d0`/`0xf1b640`).
- Tail after the blob: `0xf1b1d0` items `{u32 key, enc m, m × (u32 + 12 × u32)}`, `0x8e6510` `u32 n × {3×u32, str}`, enc `0x632d30`, enc `0xf1b340`, `u32 n × (u32,u32)` twice, enc `0x494400`, enc `0xf1b3d0`.
- Non-empty `632d30`/`f1b340`/`494400`/`f1b3d0` containers are still unhandled (seen only in the 4 largest messages, likely the player's own character). *(Overtaken: decoded, see "the player's own `SimpleCharFullUpdateIIR_t`" above.)*

`SimpleDynelFullUpdateIIR_c`: **all 1,040 exact.** Layout: `u32 len + transform protobuf, u32 len + info protobuf` (name, e.g. "Lore", "Corpse", plus a text reference), `u32, u32 rdb_type (e.g. 1010030), u16 (fitted from the data), str, u32 n × 6×u32, 8×u32` (7 floats + 1), then `u8`.

Earlier notes on `SimpleCharFullUpdateIIR_t`:
- The body starts with `u32 length` + a 44-byte protobuf (transform floats).
- Then `u8 version(2)` and the flat main block (reader `0x9a9d50`): `u8, 5×u32, str name, 3×u32, bool, u32 n + n×u32, 16×u32, bool, 2×u32`.
- Then the tail (`0xf1ab60`): `u8 version(0x61), u32, u32 length + protobuf (~2.6 KB), u32 n + n×u32, u32 length + blob (0x899720, read in 4 KB chunks), FUN_00f1b1d0(count = field +0x128 read earlier, not from the stream), FUN_008e6510 (u32 n × {3×u32, str}), …`.
- Open question: which earlier field is `+0x128` (the item count for `0xf1b1d0`). Every instance parses up to that point.

Largest remaining classes at that time *(overtaken: all decoded since)*:
- `BehaviorControlCenterIIR_c` 1,971: a phase byte; most phases carry a command-class ID, then a command object (class map `0x663a00`) whose own read includes a `CommandMessage` protobuf.
- `MoveTaskIIR_c` 1,196: a move-task factory (`0x81a880`).
- `SimpleCharFullUpdateIIR_t` 664 (`0x9a9d50`, 28+ reads).
- `SimpleDynelFullUpdateIIR_c` 443.
- `AreaFormulaIIR_t` 161 and `StopIIR_c` 157 (both have sub-readers).

### Hand-decoded bodies

- **`KnubotAnswerListIIR`** (`tools/knubot.py`): `u16 ?`, `ID32 npc`, `u32 count`, then count × (`u16` length + XML `<remoteformat>`). Each entry is one dialogue topic. Its LDB template (category 50001) is filled from named parameters: `npcname`, `npcguildname`, pronoun tokens `a`/`p`/`t`, and the player's `name`/`guildname`. John Wolf offered three topics: "Yourself", "The secret world", and one with template id 0 (probably the mission offer). The spoken dialogue lines themselves were not seen in the traffic of this capture; that the client plays a scripted cinematic from its own data after a topic is chosen is a reading not checked in code.
- **`QuestGoalIIR`**: `u32 tierStep`, `u32 goalId` (LDB 50304), `u32 state`.
- **`QuestFullUpdateIIR`** (`tools/quest_iir.py`): **all 6 instances in the capture parse exactly to the last byte.**

  The layout below comes from the readers `0x737f30` → `Quest::Read` `0x73c830` → goal list `0x73eb40`/`0x73fd30`. Primitives are BE `u32`/`u64`, `bool` = 1 byte, `str` = u16 length + bytes, `key` = 16 bytes.
  ```
  u32 iir_version(1)  u32 owner_instance
  Quest:
    u32 version(1)
    u32 head[8]        = tier_id, 1, 0, 1, 2, 1, main_quest_id, first_tier_id
    (u32 cat, u32 id)  region        -> LDB, e.g. 52000/3040 "The Savage Coast"
    (u32 cat, u32 id)  superregion   -> LDB, e.g. 52000/4 "Solomon Island"
    u32 tier_index(1..6)  u32  u64  u32
    u32 n1, n1 × item   u32 n2, n2 × item
    u32  u64
    u32 n3, n3 × item   u32 n4, n4 × item
    u32 goal_count, goal_count × goal
  bool
  item (64 B; size inferred from data, fits every count):
    u32 owner, u32 tier, (u32 rdb_type=1000620, u32 template_id, key) × 2, u32, u32
  goal:
    u32 version(1), u32 goal_type (factory 0x73f350: 2 Escort, 5 CreateItem, 7 TargetItem,
      8 FindCharacter, 9 LocateDistrict, 10 PutItemOnItem, 12 DestroyCharacter, 19 PutItemOnCharacter,
      20 GiveItemToCharacter, 21 TalkToCharacter, 22 ExternalTrigger, 23 GetItem, 24 UseItem,
      25 DestroyDestructible, 26 InteractWithObject, 27 SolveQuest)
    u32 owner, u32 tier, u32 goal_id (LDB 50304), u32 × 4
    3 × (u32, u32)
    6 × u32 -- as floats: 0, 0, x, z, radius, y   (the goal's map marker)
    3 × bool
    str goal_text (<remoteformat 50304/goal_id>)
    str target (<localized>: NPC 51000/…, object 50200/…, or 51200/… which is empty)
    3 × u32
    (class-specific read is the empty stub 0x11d1ec0 for every goal class in this build)
  ```
  RDB type 1000620 holds item templates: template 7428654 also appears as a reward in `QuestRewardUpdateIIR`. Still unnamed: a few header integers, the item records' last two fields, and the exact meaning of the four item lists (in the final tier the counts move from lists 3/4 to lists 1/2).

## Opcode = class-name hash (confirmed in code)

The n3InfoItem base constructor at `0x52acb0` (vtables `n3InfoItem` / `n3InfoItemRemote`) receives the class name and computes

```
h = 0; for c in name: h = h*31 + (signed char)c      # Java String.hashCode
```

Message constructors call it as `FUN_0052acb0("CharDCMoveIIR_t")`.

- `tools/passblob_classes.py` hashes every class name in the exe (RTTI type names, string literals and raw identifiers) and writes `passblob_names.json`, the opcode → name lookup.
- **All 56 opcodes seen in the Savage Coast capture resolve to an RTTI class name in the exe.**

Cross-check against the user's earlier table (`tsw_passblob_opcodes.csv`, 681 rows):
- every row's name hashes to its opcode;
- **496 names exist in this exe** (495 RTTI, 1 string literal) and are verified;
- **185 names do not occur in this exe** (mostly `…GameAction` classes), so they are unverified. They may come from another build or from game data.

## Text is sent as references, not strings

Dialogue, quest names, journal entries and feedback arrive as XML references that the client resolves from its localized text database (LDB):

```
<remoteformat id="18290" category="50001" key="…" knubot="0"> <parameter value="7;&lt;localized id=…"/> …
<localized id="2364" category="50300" key="…"/>
```

Categories seen in the quest capture:

| Category | Used for |
|---|---|
| 50001 | NPC dialogue (Knubot) |
| 50300 | quest names |
| 50303 / 50312 | journal entries (one per quest tier) |
| 50304 | quest goals |
| 51200 | goal and task text |
| 50000 | stock phrases |
| 50018 | scripted on-screen messages |
| 300 | system feedback (`token="NewMainQuest"`) |

**The full LDB is now extracted:** `protocol/ldb/ldb_{en,fr,de}.tsv`, with 342k / 344k / 344k strings in `category \t id \t text` form, produced by `tools/ldb_extract.py` reading the RDB in place. The source was confirmed in the exe and cross-checked against tswrdb:
- Text tables are **RDB type 1030002**. The loader at `0x55cf60` uses `0xfb772`, and tswrdb calls this type `Strings`.
- Each resource is a 12-byte wrapper followed by a `TDC2` table: `"TDC2" u32 category, u32 flags, u32 text_len, u32 count, 16B md5, NUL-separated text, then count × {u32 id, u32 ?, u32 offset, u32 length}`.
- Which table belongs to which language comes from the loose language index `Data/text/<lang>.tdbl` (`TDL1`): a header (code, names, plural rule; each string is a u32 length excluding the NUL, then the bytes and a NUL), then 148 × `(u32 category, u32 RDB id)`.
- The loose `Data/text/<lang>/<category>.tdbc` files (categories 105, 14000, 14500) override the RDB copies. 632 RDB text tables are not referenced by any index and are skipped as older or alternate copies.
- Category 51200 (goal and task text) is empty in every language, so that text comes from somewhere else.

`tools/quest_stages.py` uses `ldb_en.tsv` to print references as English (`--text` prints all of them).

## NPC conversation and quest messages (from the capture)

| Message | Dir | Meaning / layout seen |
|---|---|---|
| `GameCharAgentProject.StartConversation` | C→S | NPC `ID32` (type, instance) |
| `KnubotOpenChatWindowIIR` | S→C | opens the dialogue window for the NPC |
| `KnubotAnswerListIIR` | S→C | the dialogue topics and answers as `remoteformat` references (5.2 KB) |
| `GameCharInterface.SendConversationInfo` | S→C | partner ID and topic data |
| `GameCharAgent.RM_GetQuestFromQuestgiver` | C→S | accept mission: `u32 questId` (+8 bytes) |
| `MainQuestUpdateIIR_c`, `QuestFullUpdateIIR` | S→C | full mission state: tiers, goals, text references |
| `QuestGoalIIR` | S→C | `u8, u32 tierStep, u32 goalId, u32 state`. Each goal is sent with state 1 then 3 (likely active, then completed; inferred) |
| `QuestIIR_c`, `JournalUpdateIIR` (protobuf) | S→C | tier change and journal entry |
| `QuestRewardUpdateIIR`, `QuestCooldownIIR` | S→C | mission complete, rewards offered, cooldown |
| `QuestRewardSelectionIIR_c` | C→S | reward choice |
| `PlayStockphraseAsSubtitle` → `ReceivedStockPhraseText` | C→S / S→C | voice line with subtitle reference |
| `KnubotCloseChatWindowIIR` | C→S | close the dialogue |

See `examples/league_of_monster_slayers.md` for the full stage-by-stage decode.
