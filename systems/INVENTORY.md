# How the inventory works

A plain-English description of the player's inventory in the client (`TheSecretWorldDX11.exe`), in our own words. It covers what the client does when the player acts, and the main path for changes that come as messages.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read. **Seen in captures** means that we counted it in our own recordings of the game's network traffic. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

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

Interpretation: 0 is "failed", 1 is "done" and 2 is "waiting for the player". So gear cannot be changed in combat. The check names only the Weapon container, so clothing is not stopped here. The confirmation is the warning that an item will be bound to you. The client asks only when both are true (read, the names are those the interface gives to the two checks):

- Using the item binds it (`0xb1de00`, called `m_IsNoDropOnUse` in the interface). The item has a flag for this, or its power level is above 1 and it carries another mark.
- The item is not bound to you yet (`0xb1dcf0`, called `m_IsBoundToPlayer`).

In the game's data the first rule holds for 6,762 of the 107,410 item records we could read. For nearly all of them it comes from the power level; only 279 have the flag of their own.

## Who moves first: the client or the server

One routine (`0x66a530`, read) carries out moves between containers. Two switches tell it whether to run extra checks first and whether to send a message afterwards. If no exact place is given, it takes the first free one, and it stops when the container is full.

- **The player moves something to the bank or into a trade** (`0x66b4c0` and `0x66b460`, read): both switches are on. The client moves the item in its own copy first and then sends the move to the server.
- **A move message is carried out** (`0x714d10`, read): the same routine runs with both switches off, so the client applies a normal move and sends nothing back. A move to or from the buyback list of the shop is different: there the client only changes a counter.
- **Guild container:** the client only sends the request and does not move the item itself.
- **Taking something out of a trade:** for the player's own character the client only sends a request (`0x69cd90`, read).
- **Whole container:** another message (`0x635d30`, read) holds the contents of a container. The client goes through it place by place (`0x61edf0`, read). It removes, adds or replaces items, but an item of the same kind in the same place stays as it is.

Before a move, the client tries to put two stacks of the same item together (`0x66bbd0`, read). It fills the target stack up to its limit, leaves the rest behind, and sends a message of its own for this.

The move itself (`0x61d080`, read) refuses locked items and positions that do not exist. If the target position is taken, the two items change places.

The extra checks (`0x66a210` and `0x66a2d0`, read) limit where things can go:

- Things in "Wear" only go to "Static", and things in "Static" only to "Wear".
- Things in "Weapon" only go to "Weapon" or the Backpack.
- The bank, the guild container, a trade and crafting have checks of their own, which are not described here.

Seen in captures: the server mostly says nothing after a move. We can judge this for 277 of 533 moves outside the guild container; the others are in recordings that started after login, where the server's side cannot be read. For 232 of the 277, none of the messages we looked for named one of the two places within 5 seconds. For all 7 moves with the guild container, the server sent the guild bank message. Of the 176 moves the server sent itself, 148 were items going to the buyback list and 27 were items coming out of crafting.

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

`0xb1ea90`, read. The client looks the item up by container and position. Only if it is found does it build a request with the container and the position, and send it. Unlike a move, the item is not removed at this point.

Seen in captures: after all 27 such requests whose answer we can read, the server sent the message `RemoveItem` for the same place within 5 seconds. It holds the container, the position and the amount to remove (`0x47efe0`, read). For 5 more requests the server's side cannot be read.

The client can also carry out a delete message like its own request (`0x714f70` and `0x6690d0`, read). The server sent that one only once in all our captures. The client then refuses in some cases: when the item there is not the one the message names, when the container is a chest, and for the player's Weapon container in combat.

## Wear on gear

`0xb1bd50` and `0xb1be70`, read. Both compare two numbers of the item, and both answer "no" when the second is zero or less:

- **Broken:** the first number equals the second.
- **Breaking:** the first number is more than about two thirds of the second.

Interpretation: the first number is the wear so far and the second is the most the item can take.

## The values that gear changes

The file of an item holds a list of entries. One kind of entry (number 53045) names a value of the character and an amount, for example attack rating, critical rating, weapon power, protection or health. In the 107,410 item files we could read, 66,908 have an entry for one of the character's combat or growth values, and 35,979 have one for a rating or a weapon power that the [damage formula](COMBAT.md#the-damage-formula) uses.

**The amounts count as they stand**, at least for health (**tested**). The login message lists the worn items but no value that they change, so the client adds them up itself. For six different sets of gear, the player's full health in the server's messages was exactly a fixed value of the character plus the health from all item files of the gear. An item is made of up to three files: the item, a glyph and a signet.

All items with their values and texts are in the folder [`equipment`](../equipment/README.md). Many of the files are the same item at another quality, and some are test items.

## Size and free slots

- First free slot (`0xb1f940`, read): -1 when no container is attached; otherwise the result of a search that is not described yet.
- Number of slots (`0xb1f960`, read): 0 when no container is attached; otherwise the container's own value.
- Buying more slots (`0xa39b10`, read): goes ahead only for the Backpack and the Bank.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- It moves an item to the bank in its own copy before the server answers. So the server must put the client right when it refuses a move. Sending the contents of the container again puts items back in the right places, but by itself it does not correct the size of a stack. There is a separate message for that, `ChangeItemStackSize`.
- A delete is only shown when the server answers, normally with `RemoveItem`.

**What the server should check:**

- The item really lies at the place the request names, and the character owns that container.
- The target place exists, is free or can be swapped, and the item may go there.
- The item is not locked, for sale or offered in a trade.
- Gear does not change in combat.
- A use request fits the item, and the item is used up only once.

## Still open

- How the client undoes a move that the server refuses. We did not find a clear case in our captures.
- How the bag window itself is put together.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
