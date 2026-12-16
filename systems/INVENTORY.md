# How the inventory works

A plain-English description of the player's inventory in the client (`TheSecretWorldDX11.exe`), in our own words. It covers what the client does when the player acts, and the main path for changes that come as messages.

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
3. If the character is in combat and either side is the Weapon container, nothing is moved: the client passes on a message identifier and answers 0. The combat check (`0x5e8280`, read) tests the same state, for the same two values, as the interface's own `IsInCombat` (`0xb7ee40`, read).
4. Otherwise it tries the move and answers 1 if that worked, 0 if not.

Interpretation: 0 is "failed", 1 is "done" and 2 is "waiting for the player". So gear cannot be changed in combat. The check names only the Weapon container, so clothing is not stopped here. Which items need the confirmation is decided by item flags (`0xb1de00`, `0xb1dcf0`, read) whose meaning is not known yet; a warning before an item binds to the character would fit.

## Who moves first: the client or the server

One routine (`0x66a530`, partly read) carries out moves between containers. Two switches tell it whether to run extra checks first and whether to send a message afterwards.

- **The player moves something to the bank or into a trade** (`0x66b4c0`, read; `0x66b460`, partly read): both switches are on. For the bank the client moves the item in its own copy first and then sends the move to the server.
- **A move message is carried out** (`0x714d10`, read): the same routine runs with both switches off, so the client applies the move and sends nothing back.
- **Guild container:** the client only sends the request and does not move the item itself.
- **Whole container:** another message (`0x635d30`, partly read) replaces the contents of a container in one go.

The move itself (`0x61d080`, partly read) refuses locked items and positions that do not exist. If the target position is taken, the two items change places.

Interpretation: this is why moving items feels instant. The client does not wait for an answer, and the server's messages put things right when its view differs. How a refused move is undone has not been traced.

## Using an item

`0xb1ebe0`, read. One bit of the item's stat `0x1e` decides what "use" means:

| Bit | Item is in | What happens |
|---|---|---|
| clear | Backpack | moved to the Weapon container, with the same confirmation as above when it is needed |
| clear | Weapon | moved to the Backpack |
| set | Backpack | if the item passes a further check, a use request goes out; some items open a confirmation dialog first |

Interpretation: the bit separates items you use from items you equip, so "use" on a piece of gear equips it or takes it off. The same bit decides whether an item may go on the shortcut bar (`0xb1eb50`).

## Deleting an item

`0xb1ea90`, read. The client looks the item up by container and position. Only if it is found does it build a request with the container and the position, and send it. Unlike a move, the item is not removed at this point; that happens when a delete message is carried out (`0x714f70`, partly read). That step also refuses to delete from the Weapon container in combat.

## Wear on gear

`0xb1bd50` and `0xb1be70`, read. Both compare two numbers of the item, and both answer "no" when the second is zero or less:

- **Broken:** the first number equals the second.
- **Breaking:** the first number is more than about two thirds of the second.

Interpretation: the first number is the wear so far and the second is the most the item can take.

## Size and free slots

- First free slot (`0xb1f940`, read): -1 when no container is attached; otherwise the result of a search that is not described yet.
- Number of slots (`0xb1f960`, read): 0 when no container is attached; otherwise the container's own value.
- Buying more slots (`0xa39b10`, read): goes ahead only for the Backpack and the Bank.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- It moves an item to the bank in its own copy before the server answers. So the server must put the client right when it refuses a move. Sending the contents of the container again is one way, because the client has a message for that.
- A delete is only shown when the server's delete message arrives.

**What the server should check:**

- The item really lies at the place the request names, and the character owns that container.
- The target place exists, is free or can be swapped, and the item may go there.
- The item is not locked, for sale or offered in a trade.
- Gear does not change in combat.
- A use request fits the item, and the item is used up only once.

## Still open

- How the client undoes a move that the server refuses.
- What the item flags behind the confirmation mean.
- How the bag window itself is put together.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
