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

If you are already a ghost when a friend tries to bring you back, the client can take another path, which we have not read yet (`0xe7e7b0`, partly read).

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
- The character owns the mount or the teleport, the cooldown is over, and it may be used in this place and at this moment.
- The game master's way is open only to game masters.

## Still open

- What being a ghost changes, apart from the look.
- What a death costs, such as wear on gear. The client seems only to be told.
- Which places use waves.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
