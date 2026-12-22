# How death, coming back and fast travel work

A plain-English description of dying, coming back, mounts and teleports in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Dead, ghost, alive

Two separate marks on a character say how it is doing:

- **Dead** (`0xa3df70` for yourself, `0xb36130` for anyone, read).
- **Ghost** (`0xb7f220`, read). The game calls this the anima form.

So a ghost is not the same as a dead character. Interpretation: first you are dead and lie on the ground. When you let go, you come back at an anima well as a ghost.

## Coming back

There are four ways:

| Way | What the client does |
|---|---|
| pick an anima well | sends the number of the well (`0xa3ead0`, read) |
| a friend brings you back | shows a window with the name and the ability; you accept or refuse |
| return to your body as a ghost | when you are close to your tombstone, a window asks; if you say yes, the client asks the server to end the ghost form (`0xa3eb00`, partly read) |
| game master | a message of its own |

**The list of wells** comes from the server. The client shows the name and the distance of each. In some places it offers only the first one on the list (`0xa3e470`, partly read). Interpretation: that is the nearest one.

**Refusing a friend** (`0xa3ea60`, read): the client tells the server. If you are still dead, it then shows the window with the wells again.

**If you are already a ghost** when a friend tries to bring you back, you get the same window (`0xe7e7b0`, read). Both ways end in the same function, which keeps the offer for your answer and opens the window (`0xa3e210`, read). There is one difference: if you are not a ghost, the client also writes the offer down on your character. We have not found what uses that copy. The way for ghosts has a second condition, which we have not understood yet; if it is not met, a ghost is treated like everyone else.

## What a ghost can and cannot do

The client itself holds a ghost back in these ways:

- **Actions:** one function lets only some kinds of actions through for a ghost and drops all others (`0x9fb150`, read). The kinds are the command types listed in [`protocol/bcc_commands.json`](../protocol/bcc_commands.json).
  - Let through: moving, powers, using an item, an object or a character, and climbing.
  - Dropped: changing gear (the client shows a message), mounts, emotes, dancing, the evasive roll, hiding, searching, and finding or disarming traps.
  - Two general kinds are let through for six certain actions only. We do not know which actions these are.
- **Powers** have a second check: a ghost can use only a power that carries a mark that allows it (`0x9d3f70`, partly read).
- **Things you can interact with** (`0x999a90`, read): a ghost gets no action for another living player. Computer-controlled characters and other ghosts are passed on to the normal checks. Objects in the world are passed on only if they carry a certain mark. It is the same mark that items have.
- **Items:** an item can be used only if it carries a mark that allows it for ghosts (`0x70fd40`, partly read).
- **Trading:** a ghost cannot ask for a trade, and nobody can ask a ghost for one (`0x69c450`, partly read). The client only writes this to its log.

**How rare the marks are.** We read the game's own data: 28,741 records of powers and 107,410 records of items and objects. Only 7 powers and 67 items and objects carry the mark for ghosts. Of the 67, 63 are objects in the world, among them an anima well, ladders, doors, spirits and other parts of missions that are played as a ghost. Interpretation: a ghost cannot fight with normal powers; the few marked ones belong to such missions. We could not read 1,080 records (under 1 percent). We found no sign of the mark in them, but for some items we cannot be sure.

The interface also has a mode of its own for ghosts, next to the one for the dead (`0xa7fd90`, partly read).

## Coming back in waves

In some places all players of a side come back together, at fixed times. The client asks the server which rule applies: if the place you are in has a record for waves, it uses them (`0xa3df90`, read).

1. You sign up for a well. The client also asks for the time that is left.
2. You can pick another well (`0xa3dd60`, read) or cancel (`0xa3dd90`, read).
3. The answer from the server holds the time that is left and a count for your side.

**A nice detail:** the client remembers when it asked. When the answer comes, it takes away half of the time the question and the answer needed together (`0x725f00`, partly read). So the countdown is right even on a slow connection.

## Sprinting and mounts

Sprinting and riding are the same thing to the client. There is one message for both: on or off, which sprint ability, and which mount.

A mount is an entry in the lore, like an achievement or a piece of a story. Having the entry means having the mount. There are three types: sprint, classic and special.

When you choose a mount, the client asks for it by the number of its entry (`0xb9ffa0`, read). The number 0 means "no certain mount". With it, the client either turns riding off or asks for it without a mount, depending on one setting and on what you are doing.

## Teleports

Places you can teleport to are entries in the lore too. When you choose one, the client checks (`0xba0010`, partly read):

1. The entry exists and has a teleport.
2. The teleport is not on cooldown.

Then it sends the number of the entry and of the ability.

You can also be asked to join your team. The client gets an invitation with a name and a place, and answers with a request of its own.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server sets both marks, dead and ghost, and sends the list of wells.
- The list of wells has the best choice first, because in some places the client offers only that one.
- For waves, the server sends the time that is left when it answers. The client corrects for the delay.

**What the server should check:**

- The character is really dead, or really a ghost, before it comes back.
- The well is on the list that was sent.
- An offer from a friend was really made, is still open, and is used only once.
- A ghost is really close to its tombstone.
- A ghost does not trade or change gear, and uses only powers, items and objects that are meant for ghosts.
- The character owns the mount or the teleport, the cooldown is over, and it may be used in this place and at this moment.
- The game master's way is open only to game masters.

## Still open

- If a ghost can be attacked.
- What a death costs, such as wear on gear. The client seems only to be told.
- Which places use waves.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
