# How cutscenes, the camera and sound work

A plain-English description of cutscenes, the camera and sound in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are partly read, unless it says otherwise.

## Cutscenes are played by the game itself

A cutscene is not a film file. It is an **effect package**: a list of things with a time for each, such as a camera movement, a sound, or a character that appears. The same system makes the flashes and sounds of abilities. A cutscene is just a big one.

One entry on that list says "a cutscene starts here", and the same entry ends it (`0x6cf7b0` and `0x6cf880`). It also decides if you see the black bars at the top and the bottom.

### When it starts

`0x648800`:

1. If another cutscene is still running, the client ends that one first.
2. The client remembers which package is playing, and marks that a cutscene is active.
3. It prepares your character and the others who play a part (`0x649550`).
4. The sound changes to a mix for cutscenes.

Before it starts, everything it needs is loaded. If something does not load, the client writes that to its log (`0x693c00` and `0x693f60`).

### Pressing Escape

`0x648c90` and `0x648ef0`: the client looks up the running package and stops it, unless the character is busy with one certain kind of command. It also shows a message, whose content we did not look at.

### When it ends

`0x649040`: the sound goes back to the normal mix, and every character that had a part is set back to normal. If no cutscene is running, the client does nothing.

While a cutscene runs, some other things wait. For example, the client does not ask if you want to replace a mission (`0x9afd00`), and a line of text from a script is not shown (`0x82c640`).

## The camera

There is not one camera but eight, and only one of them is in use at a time. A number from 0 to 7 says which (`0x4c7ba0`). When the camera changes, the old one is told that it stops and the new one that it starts (`0x4c7de0` and `0x4c7ea0`).

From the names in the program, these are among them:

- the normal one that follows you;
- one for cutscenes, which moves along a path;
- one for talking to someone;
- one for when you are dead;
- one for the character window, and one for making a character;
- one that stands still, and one that follows something.

**The normal camera** has a distance that you can change. When it draws your own character, it compares a few distances to decide how clearly you see yourself (`0x4cd5e0`). Interpretation: your character fades when the camera comes too close, so that you can still see something.

**The camera for the dead** changes sides. Each time it starts, it turns the other way round than the last time (`0x4d29b0`).

**Paths.** A camera path has a name and belongs to a playfield. The windows can start one too, and say if the normal camera should come back at the end (`0xba88b0`, read). If the name is not known, the client writes that to its log and nothing moves (`0x4d8090`).

Shaking and rolling are extras that are added to the camera in use. Abilities and scripts can ask for them.

## Sound

The client uses a bought sound library, FMOD Ex. The version is in [`LIBRARY_VERSIONS.md`](../LIBRARY_VERSIONS.md). The game's own code decides what is played and how loud.

### Walls make sounds quieter

This is the nicest part we found (`0x82f030`). For a sound in the world, the client draws a straight line from you to the sound and looks at everything in between.

- Each thing on the line is made of a material, and a table says how much that material holds back.
- There are two numbers for each material. Interpretation: one for the direct sound and one for the echo.
- Several walls add up, but never to more than everything.
- If a sound is closer than a tenth of a unit, nothing is held back.
- If there is no playfield yet, every sound is made much quieter: 80 percent is held back.

### Volume

There are settings for everything together, for sounds and for music, each with a switch. The interface has more sliders, for example for music in combat. They are all shared variables; see the page about [the interface](INTERFACE.md).

At the start the client sets the main switches to "on" and the main volume to full (`0x821ad0`). Interpretation: your own settings are read afterwards.

### Music

The code has a word for each kind of music: for the menu, for loading, for the surroundings, for combat and for cutscenes (`0xa2ca70`). Scripts can start a piece of music, stop it, or change a value of it, so that the music fits what happens.

## What the server has to do with it

Not much. There are messages with which the client can tell the server that a cutscene starts or ends. We know them from the list of messages, and did not trace when they are sent. The pictures, the camera and the sound are all the client's work.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- Interpretation: the server only names the effect package by its number, and the client has the rest.
- After a teleport, the server may say that a cutscene comes first. This is on the page about [loading the world](WORLD_LOADING.md).

**What the server should check:**

- **A player in a cutscene cannot defend themselves.** Protect the character while it runs, but with a time limit. The message that the cutscene is over comes from the client, and it may never come.
- If something happens at the end of a cutscene, such as a step of a mission, do not give it twice when a player skips the cutscene or plays it again.
- Never let important rules depend on the client having seen everything. Players may skip.

## Still open

- Which number belongs to which camera.
- Which command keeps you from leaving a cutscene.
- When exactly the client tells the server about a cutscene.
- How the client chooses between the kinds of music.
- How the mouths of the characters move when they speak.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md).
