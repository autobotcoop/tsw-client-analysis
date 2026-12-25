# TSW network protocol: recovered material

## 1. Protobuf schemas (`proto/`): done

There are 37 `.proto` files, recovered from the serialized `FileDescriptorProto`s that protobuf 2.x generated code embeds in `TheSecretWorldDX11.exe`. They contain 90 message types, all proto2 syntax with no package and no services.

- **Exact:** message, field and enum names, field numbers, types, labels, defaults and imports.
- **Not original:** comments and formatting. Field order is the descriptor's, which is the declaration order of the original `.proto` (protobuf's descriptor API keeps fields "in the order in which they are declared", separately from field-number order; claims audit 2026-11-19, `Ledger\claims_audit_context7_addendum_20261119.md`).
- **Validation:** all 37 load into a protobuf `DescriptorPool` with no errors (`tools/validate_protos.py`).
- **Index:** `protos_index.json` gives each file's blob address and size, the address of the code that registers it, and its messages and dependencies.
- **Regenerate:** `tools\.venv\Scripts\python.exe tools\extract_protos.py`. The venv has `protobuf` and `pefile` installed.

Most files are named `*IIR` ("… IIR" payloads such as `CoreCharacterIIR`, `FullCharacterIIR` and `AttackResultIIR`) or `*Buf`. They are data payloads carried inside PassBlob game messages, not the outer wire format (see `PASSBLOB.md`).

## 2. Transport and framing (`PROTOCOL.md`): mostly done

BassiNet over Boost.Asio TCP. 8-byte big-endian frame header (length with a control bit, plus the CRC-32 of the payload). Control messages handle compression, ping and pong. zlib compresses the stream. No encryption at this layer. The routing header is a protobuf `RpcHeader` (destination, source, method ID; see `PROTOCOL.md`).

## 3. RPC catalog (`RPC_CATALOG.md`, `rpc_catalog.json`): IDs done

394 client→server methods with full C++ signatures, and 332 server→client messages with ordered field names. All have message IDs except 2 single-message dispatchers. Regenerate with `tools/extract_rpc.py`, which needs `strings_index.json` from `tools/build_string_index.py`.

Method-name tables (`tools/extract_name_tables.py`) added 166 messages that have no log strings: 394 client→server and 497 server→client in total. Their IDs agree with the proxy/dispatcher extraction for all 588 overlapping methods. Render the Markdown with `tools/render_rpc_md.py`.

## Capture confirmation

`tools/decode_capture.py <pcapng> [--redact]` decodes BassiNet TCP captures with `tshark`: frames, CRC check, routing protobuf, method names. Your login capture confirmed the framing, the routing header, the u16-length strings and the Universe login sequence.

## 4. PassBlob game messages (`PASSBLOB.md`): done for the observed set

- The opcode is a Java-style hash of the class name (`0x52acb0`).
- Every opcode in the in-game capture resolves to an RTTI class name in the exe (`passblob_names.json`, from `tools/passblob_classes.py`).
- NPC dialogue and quests are decoded at message level; see `examples/league_of_monster_slayers.md`.
- Text arrives as LDB references. The full LDB is extracted from the RDB (`ldb/ldb_{en,fr,de}.tsv`, about 342k strings each, via `tools/ldb_extract.py` and `tools/rdb.py`), so quest and goal text decode to English.
- Tools: `passblobs.py`, `timeline.py` (time-stamped, with incremental zlib), `quest_stages.py` (groups events by capture markers), `rpcq.py`.

## Enums of the user interface (`ui_enums.json`)

92 groups with 1,052 named numbers that the client registers for its interface scripts (`0xf4b850`, `0xbbafe0`), such as `LoginState`, `AttackResultType` and `ItemEquipLocation`. Two groups could be checked against another source: `QuestMediaType` equals the enum of the protobuf schema, and all 72 numbers of `Stat` agree with `stat_names.json`. `scope` is the C++ scope written in the client's text, where it has one. Regenerate with `tools/ui_enums.py`.

`enum_fields.json` says which message fields hold which of these enums, as far as the value was followed through the code: the loot mode of `TeamSetLootOption`, `RaidSetLootOption`, `TeamLootOptionChanged` and `RaidLootOptionChanged` (`GroupLootMode`), and the two fields of `MinigameMatchEnded` (`PvPMatchMakingSide`, `PvPMatchResult`). A name that is alike is not enough: `AddShortcut.i_eType` is 2 for `ShortcutType.e_SpellShortcut`, but it also carries a 6 (`Shortcut.AddAugment`), which that enum does not have. `tools/rpc_bodies.py`, and through it the Wireshark sidecar, prints the enum names of these six fields beside their numbers; a number the enum does not have stays a bare number. Its `passblob_links` and `stat_links` do the same for PassBlobs: the result, the attack type, the offensive and defensive level and the aegis type of `AttackResultIIR`, the goal types of quests, three fields of a spawn, and seven stats; `tools/passblob_bodies.py` puts the names into `enum_names`. `AttackResult.attack_type` was settled by the abilities: for all 602 captured abilities that have a type, the number sent is the one `GetSpellAttackType` makes of the ability's own record; heals are always 3. `AttackResult.damage_type` is no interface enum: the combat log uses it as the number of a text in category 600 (`text_links`). Still open: `aegis_attack_type` and the stat `e_Side`.

## 5. Login (`LOGIN_FLOW.md`): done

Challenge/response with Diffie-Hellman (2048-bit, fixed server key compiled into the client) plus TEA-encrypted `a|b|c` credentials (`0x83f110`). The Territory Manager, game-server and chat stages are traced in `LOGIN_FLOW.md` too.
