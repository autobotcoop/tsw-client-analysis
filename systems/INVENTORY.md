# How the inventory works

A plain-English description of the player's inventory in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: it covers what the client does when the player acts, not yet what happens when the server answers.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Containers

Everything that can hold items is a container, with an identifier made of a type and an instance. The client registers these types for its interface scripts (`0xbbafe0`, partly read):

| Type | Container | Type | Container |
|---|---|---|---|
| `0x65` | Weapon | `0x72` | Mail |
| `0x68` | Backpack | `0x73` | Loot |
| `0x69` | Bank | `0x74` | Belt |
| `0x6b` | Chest | `0x75` | Trading post |
| `0x6c` | Trade | `0x76` | Buyback |
| `0x6d` | Guild | `0x77` | Crafting |
| `0x6f` | Shop | `0x78` | Static |
| `0x70` | Resource | `0x79` | Wear |
| `0x71` | Quest | | |

Interpretation: what a character has on is split over two containers. The interface uses "Weapon" for the gear on the character sheet and "Wear" for clothing.

## Moving an item

`0xb1e280`, read. The caller gives the source container, the source position and the target position. In order:

1. If this inventory has no container attached, or there is no item at the source position, the answer is 0.
2. If the target is the Weapon container and the item needs a confirmation, the client remembers the request, opens a dialog and answers 2.
3. If a certain check on the player's character is true and either side is the Weapon container, the client passes on a message identifier and answers 0.
4. Otherwise it tries the move and answers 1 if that worked, 0 if not.

Interpretation: 0 is "failed", 1 is "done" and 2 is "waiting for the player". Not known yet: which items need the confirmation, and what the check in step 3 tests.

## Using an item

`0xb1ebe0`, read. One bit of the item's stat `0x1e` decides what "use" means:

| Bit | Item is in | What happens |
|---|---|---|
| clear | Backpack | moved to the Weapon container, with the same confirmation as above when it is needed |
| clear | Weapon | moved to the Backpack |
| set | Backpack | if the item passes a further check, a use request goes out; some items open a confirmation dialog first |

Interpretation: the bit separates items you use from items you equip, so "use" on a piece of gear equips it or takes it off. The same bit decides whether an item may go on the shortcut bar (`0xb1eb50`).

## Deleting an item

`0xb1ea90`, read. The client looks the item up by container and position. Only if it is found does it build a request with the container and the position, and pass it on.

## Wear on gear

`0xb1bd50` and `0xb1be70`, read. Both compare two numbers of the item, and both answer "no" when the second is zero or less:

- **Broken:** the first number equals the second.
- **Breaking:** the first number is more than about two thirds of the second.

Interpretation: the first number is the wear so far and the second is the most the item can take.

## Size and free slots

- First free slot (`0xb1f940`, read): -1 when no container is attached; otherwise the result of a search that is not described yet.
- Number of slots (`0xb1f960`, read): 0 when no container is attached; otherwise the container's own value.
- Buying more slots (`0xa39b10`, read): goes ahead only for the Backpack and the Bank.

## Still open

- What the client does when the server answers or changes the inventory by itself.
- Which items need a confirmation, and which check blocks changes to the Weapon container.
- How the bag window itself is put together.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
