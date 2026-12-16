# How combat works

A plain-English description of combat in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: the combat state, targets, what happens when an ability is used, and what a hit looks like when its result comes back.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## In combat or not

Each player character has a small record with its combat state, a number from 0 to 3.

| State | "Threatened" (`0xb7ef60`, read) | "In combat" (`0xb7ee40`, read) |
|---|---|---|
| 0 | no | no |
| 1 | yes | no |
| 2 | yes | yes |
| 3 | yes | yes |

- **Where it comes from:** a message carries the new state, and the client stores it (`0x63b530`, read).
- **Changing state** (`0x69b990`, read): the client announces each change to the rest of the program, with a different event for each state. It also makes one extra call when the state leaves 0 and another when it returns to 0.
- **One odd rule:** a change from 3 to 2 is ignored.
- **Exceptions:** while the character has one of three particular effects, the state is kept at 0 whatever the message says. Which effects these are is not known yet.
- **Other characters:** for characters that are not players, a separate message only says "in combat" or "not in combat" (`0xf33f00`, read).

Interpretation: 1 means something has noticed you, and 2 and 3 are two kinds of real combat. What separates 2 from 3 is not known.

The state is used outside combat too: gear cannot be changed in states 2 and 3 (see [How the inventory works](INVENTORY.md)).

## Targets

A character has two targets at the same time: an offensive one (`0xb7f810`, read) and a defensive one (`0xb7f8c0`, read). The interface sets a target with one call (`0xb9c5f0`, read), without saying which of the two it is.

Interpretation: the client picks the right one from what the target is, so you can fight an enemy while you keep an ally selected.

## Using an ability

1. **The button** (`0xba32a0`, read): if the call names a target, that target is set first. Then the client takes whatever is in that place on the bar and tells it to act.
2. **The ability** (`0x6b1920`, read) hands its number to the part of the character that controls behaviour. Mounts take a separate path.
3. **The control step** (`0x9fa270`, partly read) looks the ability up, checks what the character is already doing, and builds a command for it. If the ability needs a target and there is none, the client can look for one within a set range.

Interpretation: the command then waits its turn in the character's command queue, which also feeds the cast bar.

## What a hit looks like

The result of an attack arrives as a message with one entry per attacker and target. The field names come from the client's own message description, and the numbers from the table the client registers for its interface (`0xf4b850`, partly read).

| Part | Values |
|---|---|
| Result | 0 hit, 1 critical hit, 15 heal, 16 critical heal, 18 evade |
| Offensive level | 0 missed, 1 glancing, 2 normal, 3 heavy, 4 overwhelming |
| Defensive level | 0 penetrated, 1 blocked, 2 normal |

An entry also holds the damage and its type, the ability used, whether it was a critical hit and whether it was the killing blow. Separate lists cover damage that was absorbed or passed to someone else, and AEGIS damage.

The client turns each entry into its own form and passes it on (`0xf30e40`, partly read).

Interpretation: the amounts and the outcome come with the message, so the server decides them and the client shows them. No damage formula was seen in the parts read here.

## Still open

- What separates combat state 2 from state 3, and which three effects keep the state at 0.
- Which checks the client makes itself before it sends an ability, such as resources and cooldowns.
- How weapon resources build up and are spent.
- How buffs and debuffs are kept.

The layout of the result message is in [`protocol/proto/LAYOUTS.md`](../protocol/proto/LAYOUTS.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
