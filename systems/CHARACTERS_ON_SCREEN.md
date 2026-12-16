# How characters get onto the screen

A plain-English description of how the client (`TheSecretWorldDX11.exe`) builds and draws a character: its body, head, clothes, weapons and name. It is for other players and monsters as well as for you. It is in our own words, and it is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are partly read.

How you choose your own face and body is on another page: [making a character](CHARACTER_LOOKS.md).

## A character is put together from parts

The client has one kind of object for everything that can stand in the world and be seen. It has a place, a direction and a body. The other parts are fixed to the body.

- **The body** comes first.
- **The head** is a part of its own. Without a body the client cannot put a head on, and writes that to its log (`0x5243b0`).
- **Other things**, such as a weapon, are hung on fixed places of the body. Each place has a number. The client can add something to a place (`0x5263e0`), take it away (`0x526930`) or move it to another place (`0x526f60`).

The client also keeps a list of what hangs where. If something is added before the body is there, it is still put on the list. Interpretation: it is hung on the body later, when the body has been loaded.

## Weapons

There are three places for weapons: the first, the second and the extra one. For each, the data of the weapon names two places on the body: one for when it is in use and one for when it is put away (`0x9ba330`). If the data has no place, the code has a usual one, such as the right hand or the left hip. If the place is a number below zero, the weapon is not shown at all.

## Clothes and other looks

Clothes are not simply hung on the body. They are **looks packages**. A package can change several things about the body at once, and one package can have several versions, for example in other colours.

- **Adding one** (`0x8c5870`): the client looks if the character already has this package, and loads it if needed.
- **Choosing the version** (`0x906cc0`): the client looks for the version it was asked for. If there is no such version, it takes the usual one of the package. If that is missing too, it picks one in another way; the log calls it random.
- **Taking one off** (`0x8c5e00`), or all of them at once (`0x8c64c0`).

Cutscenes and effects use the same packages to change how someone looks for a while.

## Waiting for the files

Everything is loaded in the background, so the game does not stop when someone walks into view. One function answers the question "is this character complete?" (`0x8d1260`). It can look at three things:

1. Is the description of the body there, with all its parts?
2. Is everything there that the character holds or wears on a fixed place?
3. Are all looks packages there?

Whoever asks can choose which of the three matter.

## Hiding

A thing in the world can be hidden without being removed (`0x68a190`). It then becomes fully see-through, but the client still knows it. Showing it again makes it fully visible.

## Simple things

Doors, chests and other simple things use the same system with less in it. The server can change them while you look: another animation, an effect that starts or stops, another model, or another name (`0x639710`).

## Marks and names above the head

**Mission marks.** There are four: a new mission or one you already have, and each of them in an active and an inactive form. The mark is a small effect that hangs on a fixed place of the body like everything else (`0x525b90`). When the mark changes, the old one is taken away first.

**Name tags** are drawn by the interface, not by the 3D world.

- The client works out where on the screen the tag belongs (`0xb35d00`). If the character is behind you, it gives a place far outside the screen, so that you do not see the tag.
- The interface can ask for all tags again. The client then goes through every character it knows (`0xfa3340`).
- It can also ask how a character feels about you, for the colour of the tag (`0xfa3300`). If the character is not known, the answer is -1.

The code has a list of kinds of tags: for yourself, your team, your raid, your cabal, friendly and hostile players, friendly and hostile monsters, bosses, weak monsters, targets of a mission, and game masters.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server names things by number: the body, the head, the looks packages and the items. The client has the models.
- The full description of a character should come before any change to it. If the client does not know a character, it cannot change it.
- If a number does not exist in the client's data, the character may be incomplete or not visible. Check the numbers against the game's data before you send them.

**What the server should check:**

- **Only send characters that the player could see.** If the client knows about a hidden player, a changed client can show them. This matters most for PvP and for anything that makes someone invisible.
- Do not let a player choose any looks package they like. Check that they own the clothes.
- Do not send private things about other players together with their looks.

## Still open

- Which message carries which part of the looks of another player.
- How many characters are drawn when a place is very full, and how the client picks them.
- How moving cloth and hair work.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md). The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
