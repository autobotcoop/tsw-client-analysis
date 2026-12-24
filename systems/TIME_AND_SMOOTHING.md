# Time, frames and smooth movement

A plain-English description of how the client (`TheSecretWorldDX11.exe`) keeps time, how it limits its frames, and how it makes the movement of others look smooth. In our own words.

How to read it: **Read** means we read the decompiled code, and the machine instructions where the point depends on them. **Partly read** means only the part in question was read. **Interpretation** means our best explanation, which may be wrong. A function named on this page is read, unless the text says "partly read".

## One step of the game

The client does everything in steps. One step (`0x421170`, partly read) gives one picture:

1. Load what is needed and do small waiting jobs, for about 5 milliseconds at most.
2. Wait, if there is a frame cap.
3. Read the messages from the server.
4. Look at the clock: how much time has passed since the last step?
5. Handle keys and mouse, move the world on by this time, then the interface and the sound.
6. Hand over the drawing orders. What happens then is on the page [Drawing a frame](DRAWING_A_FRAME.md).

There is no fixed step. If a step took 20 milliseconds, the world moves on by 20 milliseconds.

## The clock

The clock (`0x97e7c0`) counts in whole milliseconds. If no millisecond has passed yet, it waits for the next one. So a step is never zero long.

It has four ways to run:

| Way | What it does |
|---|---|
| normal | real time |
| scaled | real time, faster or slower by a factor from 1/1000 to 1000 |
| fixed | every step has the same length, however long it really took |
| set from outside | the time is given, for example for recordings (interpretation) |

A message can switch between them (`0x535cd0`), and so can scripts (`0x8745c0`). We think this is for testing.

**A very long step is not cut.** If a step is longer than 4 seconds, the client writes a warning into its log and still uses the full time (`0x50dcd0`, partly read).

## The frame cap

There is a chat command, `/capfps`, that sets the most frames per second (`0xa87f70`). With 0 there is no cap, and this is also the value at the start (`0x41f3d0`). We did not check who may use the command.

**The cap does not work as it should.** The client looks at the clock, sleeps for the time that is left, and then saves the time from *before* the sleep. In the next step it takes its own sleep for work, and sleeps too little. We saw this in the machine instructions. What follows from it, calculated and not measured in the running game:

| Cap | Work per step | Frames per second you get |
|---|---|---|
| 30 | 5 ms | about 53 |
| 60 | 5 ms | about 95 |
| 60 | 10 ms | about 77 |

The steps can also be uneven, one long and one short. For a rebuilt client the repair is one line: save the time after the sleep.

## While the loading screen is up

While the loading screen of a teleport is shown, the client does steps 3 to 5 only every half second, except in two of the states between login and playing. In between it goes on drawing. The frame cap is off for this time.

## How others move smoothly

The client does not play back old positions, and it does not wait for the next message. It simply lets every character go on:

1. **Between two messages** a character keeps its last speed and its last turning. Every step moves it on by the time that has passed (`0x80e270`, `0x8110b0` and `0x80c0f0`, partly read).
2. **A new message** brings a new place. The client looks how far the shown place is from it (`0x80e710`).
3. **Less than 3 units:** the character is not put there. The client keeps the difference and removes it on the way, always in 0.3 seconds. A big difference is removed faster than a small one, so the time is the same.
4. **3 units or more:** the character is put there at once. This is the jump you see when the connection is bad.

If the next message comes before the 0.3 seconds are over, the client measures again and starts anew.

Some more details:

- A long step is cut into pieces of at most 0.4 seconds for moving. So a character does not run through a wall only because one step was long (the reason is our interpretation).
- Falling gets faster, but never more than 50 units per second.
- The body normally turns at once. There is a second way, where it turns at up to 5 radians per second, a half turn in about 0.6 seconds. We did not read when it is used.

## For anyone who builds a server or a client

This part is our advice, not something we read in the client.

- A lost message does little harm as long as the character goes straight on. A message about a **stop** or a turn matters more: without it the character runs on.
- Keep the difference under 3 units, or players see jumps. A character that runs 6 units per second is 3 units off after half a second.
- For a new client: save the time after the sleep, and cut very long steps for the whole world, not only for moving.

## Still open

- Who sends the message that changes the clock, and if a normal server ever does.
- When the slow turning of the body is used.
- The step of the physics library in each frame.

See also: [Movement](MOVEMENT.md), [The ground and the walls](COLLISION.md).
