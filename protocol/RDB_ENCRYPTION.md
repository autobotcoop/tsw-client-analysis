# Encrypted RDB resources and item decryption keys

Status (2026-11-08): the mechanism is recovered from the client; it has **not** yet been tested on real encrypted data, because no capture so far carries a key for an encrypted resource.

## Client code

| Address | Role |
|---|---|
| `0x949710` | RDBSource decode: optional zlib inflate, then checks the `RDBH` header |
| `0x949a00` | Decrypts the resource with the resource ID's key (asserts `!cID.GetDecryptionKey().IsNull()`, RDBSource.cpp) |
| `0x83e530` | TEA decrypt of one 8-byte block (key passed in `EAX`) |
| `0x949d40` | Logs "Failed to decrypt resources %u:%u" |

## Encrypted resource layout (little-endian)

| Offset | Field |
|---|---|
| 0 | magic `0x48424452` (bytes `RDBH`) |
| 4 | version = 1 |
| 8 | method; low nibble 1 = TEA |
| 12 | real (plaintext) size |
| 16 | unused |
| 20 | `ceil(real_size / 8) * 8` bytes of TEA-encrypted 8-byte blocks |

Cipher: standard TEA decryption, 32 rounds, delta `0x9E3779B9`, starting sum `0xC6EF3720`. The 16-byte key is the resource ID's `DecryptionKey`; in protobuf form that is `ProtoDecryptionKey` `key1..key4` = `k[0..3]`. Output is truncated to the real size. The layout holds for all 1,466 encrypted resources in the local RDB.

## What is encrypted locally

- Only RDB type **1000020** (tswrdb name: "Items", `TB` format): 1,466 of its 1,495 entries are encrypted (re-checked on 2026-12-25 over all 566,427 files in the game folder: 1,466, and no file of another type).
- None of the 143,296 files that the index names but the game folder lacks is of this type. None of the first 9,566 of them that we fetched from the update server is encrypted.
- Type **1000620** ("Item Data", 107,870 entries; the count re-checked on 2026-11-19 from a copy of `le.idx` by `tools/check_632d30.py`) is stored in plain form. The client handles both types together as item templates (`0x716f10`).
- The encrypted "Items" share only one ID with "Item Data", and no local RDB resource references them by `type, id`.

## Item keys seen in captures

`ProtoAcgItem` carries three `ProtoDecryptionKey`s and three template IDs. Across eight captures, including a full inventory and bank in `FullPlayerCharacterIIR`, these were seen:

- 356 distinct items, referencing 376 templates. All templates are plain type 1000620.
- Keys are **one-to-one with templates**: a template always comes with the same key, and no key is shared between templates. They are static per-template content keys.
- `key1 == key2` and `template1 == template2` in every equipped item; `key3` / `template3` differ.
- Re-checked 2026-11-10 over all 11 captures (2,631 `ProtoAcgItem`s, 491 distinct templates): **keyN belongs to
  templateN**. In every item the pattern of equal keys is exactly the pattern of equal templates (an unset template
  counts as one value), and no template ever appears with two different keys. "Two of the three key sets are
  duplicated" is therefore not a rule of its own: it happens whenever two template slots hold the same template or
  are both unset (key1 = key2 in 1,594 items, key2 = key3 in 909, no two equal in 128).
- The field layout (keys 1-3 as `ProtoDecryptionKey` with four `fixed32`, then `fixed32` template1-3, `uint32`
  level, `fixed32` hash) is the exe's own descriptor (the comparison with a schema a fellow contributor published
  has no saved record, so it is not repeated here; claims audit 2026-11-19). The
  binary item record read by 0x539f00 carries the same content as 5 x u32 plus three 16-byte keys.
- Because the templates are stored in plain form, these keys are unused on a current install. (An earlier note read them as a leftover from a time when item data shipped encrypted; that was an unverified reading. The 2026-11-19 trace below shows when the client does use them.)

## Where a key for the encrypted type is used (static reading, 2026-11-15)

Read from the client's code and Ghidra's disassembly only; no capture, no key value.

- The TEA block routine `0x83e530` has three direct callers: the RDB decrypt `0x949a00`, the text-database decrypt
  `0x55c540` (`ldbface.cpp`, a 20-byte key) and `0x832150` (parses a global string as two hex numbers, TEA-decrypts it
  and compares the halves). Only `0x949a00` handles item resources.
- `0x949a00` has one direct caller, the RDB decode `0x949710`, reached from the `ResourceManager` fetch (`0x933490`) and
  from `0x941a90`. The key travels inside the `ResourceID_t`: four key dwords, then the id (+0x10) and the type (+0x14).
- An item-data object (`RDBACGItemData_c`) holds its three template references as three such records at +0xb8, +0xd0
  and +0xe8 (key, id, type each). The template handler is its vtable slot 8 (`0x716f10`), which accepts type 1000620
  or 1000020.
- Its vtable slot 9 (`0x7171f0`): for a resource of type 1000620 whose id matches one of the three slots, and only
  while the global at `0x1ac7dac` equals 2, the client changes that slot's type to **1000020** and requests the same id
  again **with the slot's own key** (the key that came with the item record). The global has exactly one writer, the
  client start-up routine (`0x41f550`, slot 1 of `Platform_c`), which stores 2 unconditionally, so this path is live
  in the shipped client. Reading slot 9 as a "not found" fallback was an inference from the code; the next point shows
  who calls it and when (2026-11-19).
- Who calls slot 9, and when (static reading, 2026-11-19): slots 8 and 9 are the two outcome
  callbacks of the base class `ResourceUser_t` (RTTI: `RDBACGItemData_c` derives from `ResourceUser_t`, `PtrTarget_c`,
  `WeakPtrTarget_c`; the base's own slot 8 / 9 are `0x934b40` / `0x934c10`, both of which take the resource off the user's
  pending set). The resource manager calls them through the user's vtable in two places:
  - `0x947880`, the completion of an asynchronous resource request (reached from the manager's pump `0x920640`, which
    empties the list of finished requests): a request that ended loaded (state 8) calls every user's slot 8 with the
    resource id; a request that ended in any other state calls every user's slot 9; in state 6 the manager also logs
    that the resource exists in none of its RDB sources.
  - `0x920db0`, the manager's request entry (reached from `ResourceUser_t`'s request methods `0x9347c0` / `0x934960` and
    its queued-load worker `0x934fe0`): for a resource the manager has already finished, state 6 or 7 calls the user's
    slot 9 (with a log line that the resource previously failed), state 8 slot 8 (already loaded).
  - The fetch from the RDB server is `0x933490`, slot 5 of class `RDBServerSource`; it returns 2 when the id is in
    neither the local dataset index nor on the server.
  So slot 9 of `RDBACGItemData_c` runs when the item's request for its plain template (type 1000620) fails, at once or
  for a resource that had failed earlier; only then, and only while the global at `0x1ac7dac` equals 2, is the same id
  requested again as type 1000020 with the slot's own key. The mapping of the state numbers to "failed" rests on the
  manager's dispatch and its log lines, not on a name in the code.
- Consequence: an encrypted item is fetched only when the plain template with the same id is not available, and its
  key is the one the server sends in the item record for that slot. Since the two local types share only one id, an
  item record whose template id is one of the 1,495 type-1000020 ids is exactly the capture that would exercise it.
- Type constants in code: 1000020 (`0xf4254`) appears in 19 instructions in 14 functions, 1000620 (`0xf44ac`) in 38 in
  24 (`deckey_typeconst.json`).
- No key the server sends is stored in the executable: of the 4,964 random-looking 16-byte key values found in the
  protobuf item records of all cached captures, none occurs in the exe's bytes (`deckey_exe_scan.json`); the few
  whole-value matches are low-entropy small-integer data. A key derived at run time, or one in the binary item-record
  form only, would not be seen by this byte search.

## Open goal

Capture something that might reference an encrypted type-1000020 resource with a key and test the mechanism on it. Candidates are crafting (`RequestRecipeInfo(levelId, templateId1, templateId2, key1, key2)`), rare or event items, and store or reward items. Ordinary loot is unlikely to help.
