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

**Which model a weapon has.** The item names it:

- **The first model** (`0x7120f0`): the client looks at key 239 first, but only for one of the sexes, then at key 42, then at key 12. Nearly all weapons in our captures use key 12. Five weapons for the extra place use key 42.
- **The second model** (`0x61aff0`): key 2000119. Interpretation: it is for weapons held in both hands, such as a pair of pistols. Of the 185 weapon items that we looked at, 30 have one.

**A weapon can look like another one** (`0x61b2c0`, `0x61aff0`). It can carry the number of a second item under key 1359. The client then takes both models from that item. If it cannot find the item, it uses the weapon's own models. In our captures only the first and the second weapon do this, never clothes. A weapon and the item it looks like always both have a second model, or both do not (75 pairs). Interpretation: the number comes from `visualOverride` in the message of the server. We did not follow the whole way from the message to the key.

## Clothes and other looks

Clothes are not simply hung on the body. They are **looks packages**. A package can change several things about the body at once, and one package can have several versions, for example in other colours.

- **Adding one** (`0x8c5870`): the client looks if the character already has this package, and loads it if needed.
- **Choosing the version** (`0x906cc0`): the client looks for the version it was asked for. If there is no such version, it takes the usual one of the package. If that is missing too, it picks one in another way; the log calls it random.
- **Taking one off** (`0x8c5e00`), or all of them at once (`0x8c64c0`).

Cutscenes and effects use the same packages to change how someone looks for a while.

### From a piece of clothing to its files

1. The server says which item is worn. The client looks up the item in its own data (type 1000620).
2. The item has an action "add a looks package" (`0x704500`). Its first value (key 1206) is the number of the package, the second (key 1207) the version. Taking the item off removes the package (`0x704680`).
3. The package (type 1010226) is a message in the form of [`LooksPacket`](../protocol/proto/LooksPacket.proto), and nothing else. It has one or more versions, and each version is a list of pieces.
4. A piece names a file: a mesh (index file, type 1010030) or a texture (type 1010004). Some pieces have no file. They change only colours or the like (interpretation).

**The slot number does not say where clothes are worn.** Each piece can have a `SlotType`. All clothes for players that have one have the same number, 22, from the hat to the shoes. Other characters use other numbers between 0 and 24 for their parts. The numbers 15 to 21 belong to the head (interpretation, from the names of the packages). We found no place in the code for looks packages that reads the number, but we did not search the whole client. So where a piece sits comes from the mesh and its bones, not from this number (interpretation).

For a mesh piece the client then sets, where the piece says so (`0x908330`, `0x908a10`):

- **which material** of the mesh it means, by name, and the colours for it;
- **if it is tucked in**, at the waist or at the arms;
- **the shape**: how strongly named changes of the mesh are used, for example for the nose or the jaw.

**Packages that push others away** (`0x8d2080`). The field `Exclusive` decides:

| Value | What happens |
|---|---|
| 1, full | all other packages are switched off, and new ones are refused |
| 2, body only | the same, but packages of the kind "character creation" stay |
| 4, unique | the others are switched off, and nothing new is taken as long as it is there |

**Tested on all 12,476 packages:**

- All can be read. None names a usual version, so without a valid number the client always picks a version at random. For 11,975 packages there is only one anyway.
- 9,921 items name a package. Every piece of clothing that players wore in our captures is among them, 4,109 in all.
- Clothes are made for one sex. In 4,103 of the 4,109 cases the name of the package has the sex of the wearer.
- For clothes, people, faces and new characters, 9,195 of 9,199 meshes have all their bones in the skeleton of the players. (Those that could be checked: about half of the meshes for clothes are not on our computer. The client seems to fetch such files when it needs them.) For monsters it is fewer than half, as they have skeletons of their own.

Interpretation: so any clothes fit any human body. The mesh for the other sex is another item.

## Waiting for the files

Everything is loaded in the background, so the game does not stop when someone walks into view. One function answers the question "is this character complete?" (`0x8d1260`). It can look at three things:

1. Is the description of the body there, with all its parts?
2. Is everything there that the character holds or wears on a fixed place?
3. Are all looks packages there?

Whoever asks can choose which of the three matter.

## Which message brings the looks

When a character comes into view, the server sends one full description of it. The part called [`CoreCharacterIIR`](../protocol/proto/CoreCharacterIIR.proto) has nearly everything about the looks. The names come from the client itself:

| What you see | Field |
|---|---|
| the body | `sex` and `monster_data`, with `monster_scale` for the size |
| the head | `head_mesh` |
| a looks package | `looks_package` |
| clothes and weapons | `inventory_entry`: the place and the item, and `visualOverride`, the number of an item that a weapon should look like |
| what is shown and what is not | `appearance_flags`, only for players |
| a mount | `mount_mesh`, `mount_scale` and `mount_flags` |
| the name | `name`, `firstname` and `lastname` |

The same message says which weapon is in use, the title, and the kind of monster. The details are in [`PASSBLOB.md`](../protocol/PASSBLOB.md).

Another player is described in the same way as you yourself. Our captures have 445 such descriptions, and they have every group of fields that your own has: the body, the head, the looks package, the title, the team and the cabal. Clothes and weapons come as a list of items, with their place on the body. A weapon can carry another look than its own (`visualOverride`). The server also sends things that nobody can see, such as the other player's passive abilities.

The number in `monster_data` leads to the skeleton, the meshes and the animations. The way is on the page [Skeletons](SKELETONS.md).

What a looks package itself holds is in [`LooksPacket`](../protocol/proto/LooksPacket.proto): for each version a list of pieces with their colours, the place on the body, and if a piece is tucked in.

## Many characters in one place

We looked for a highest number of characters, and found none. What we found is that the client saves work on characters that are far away (`0xcbb080`):

- **Fewer bones.** Beyond a first distance, the client moves only a part of the skeleton. At the start this distance is 10.
- **Simpler movement.** Nearby, several animations are mixed, such as running and swinging a weapon. Beyond a second distance, only the strongest one is used. At the start this distance is 60, and it is longer for a big character.
- **In a cutscene nobody loses bones**, however far away they are.

There are also two settings for how far away characters are drawn, and how far away they are drawn well. At the start they are 200 and 15 (`0xcb1fe0`). The client stores them, but we found no code that reads them. Interpretation: they may be left over from an older version. The graphics system also leaves out what is hidden behind something else; that part is a bought library, Umbra.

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
- **The server has to limit crowds.** The client has no highest number that we could find, so a server that sends everyone in a full place makes the game slow for all of them.
- Do not let a player choose any looks package they like. Check that they own the clothes.
- Do not send private things about other players together with their looks.

## Still open

- If the two distances for drawing characters are used somewhere that we did not find.
- How the animations are chosen and mixed is on the page about [animation](ANIMATION.md). There we found nothing that calculates moving cloth or hair.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md). The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
