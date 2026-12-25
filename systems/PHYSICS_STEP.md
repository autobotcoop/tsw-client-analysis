# The physics step

What the client (`TheSecretWorldDX11.exe`) works out in the world of shapes in each frame, in our own words. The page [The ground and the walls](COLLISION.md) explains what this world is and how you are moved through it.

How to read it: we read the functions named here in the decompiled code, and the step itself also in the machine instructions. Two scripts then checked the main statements. The physics library PhysX (version 3.2) is built into the program without names or texts. So what its own functions are called is **interpretation**: it rests on their order in the library's tables and on how they are used.

## In short

- Once in each frame the client tells PhysX how much time has passed, and waits until it is done.
- **Almost nothing moves by physics.** Walls and ground stand still. Characters and other moving things have bodies, but the game moves them; PhysX only follows.
- We found only two things that really move by themselves: test objects of a developer command, and particles, which need an NVIDIA graphics card.
- A rebuilt client can leave the step out for the game itself. What it cannot leave out are the **questions** to the world of shapes, such as "what is under my foot?".

## The step

When the client moves the world on, each place does this (`0x51d2a0`), once per frame:

1. It lets a list of helpers do their work (`0x51e090`).
2. It does the physics step (`0x8b4850`).
3. It goes through every thing in the place, moves it on, and removes those that are finished (`0x51d4a0`, partly read).

The physics step itself:

1. Is it switched on? The setting `pxcRunSimulation` decides. Its start value is 1, so yes.
2. Lock the world, so that no other thread can use it.
3. Cut the time into parts of at most **0.05 seconds**, and work out one part after the other. A frame of 20 milliseconds is one part. A frame of 120 milliseconds is three: 50, 50 and 20.
4. After each part, wait for the result. This thread does nothing else in the meantime.
5. Look at all bodies that can move and are not at rest. If somebody has asked for it, tell them the new place.

PhysX may split its work into small jobs. The client gives them to its own [background threads](THREADS.md) (`0x8b21d0`).

The parts have a limit in length but not in number. After a very long frame the client does many of them in one go, because [a very long frame is not cut](TIME_AND_SMOOTHING.md).

Gravity is 9.81 downwards (`0x8b45d0`). This is not the falling of characters: the game works that out by itself, with 30, see [The ground and the walls](COLLISION.md).

## What has a body

We looked for every place in the program that makes a body that can move:

| What | Who moves it |
|---|---|
| characters: an upright shape, round at both ends (`0x80f680`) | the game |
| other things with a shape of their own (`0x522bb0`) | the game |
| bodies from the collision files (`0x8bb140`) | nobody: we found none in the files, see below |
| boxes and balls of a test command, "Spawn a test rigid body" (`0x585680`) | PhysX |

The first two get a mark that says: do not move by yourself (`0x8bb300`; interpretation: "kinematic" in PhysX). Each time the game moves such a character, it tells PhysX the new place (`0x80bd70`, `0x8bb390`). The bodies of the test command do not get the mark.

**The collision files.** The code could read bodies that move, but we found none:

- In the 74 files in text form there are 96,501 bodies that stand still, and not one that can move, no cloth and no particles.
- In the 193 files in compact form there are 306,668 bodies of the kind we take for standing still, and none of the kind that can move.

The other files of these types are not on our computer.

## Particles

At the start the client also tries to load the effects library APEX (`0x8b2a00`). It keeps it only if the computer has an NVIDIA graphics card with CUDA and a driver that is new enough. If not, it goes on without.

We found one use: a cloud of up to 100,000 particles, moved by a whirling wind (`0xcb7770`, `0xdbd190`; the source file is called `dissolvingparticles.cpp`). It also needs a graphics card of the Direct3D 11 level (`0xc3d760`). Without these the effect is left out. If APEX is there, the physics step runs through it instead of through PhysX directly.

## For anyone who builds a client

This part is our advice, not something we read in the client.

- Keep the shapes and the questions, and tell the library when a character or a thing has moved.
- You do not need a step of fixed length for the game, because we found no place where the physics decides where a character is.
- If you add things that fall or roll, 0.05 seconds is a coarse part. Shorter parts are steadier.

## Still open

- When a character or thing gets its body, how large it is, and what decides that.
- Which game effect the dissolving particles belong to.
- What the helpers before the physics step are.
