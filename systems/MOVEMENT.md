# How moving around works

A plain-English description of movement in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: who decides where a character is, what your client sends, and how the server moves the others.

How to read it: **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are partly read.

## Who is in control

Everything that can move has a "vehicle" in the client, even a person on foot. A vehicle is in one of three states:

| State | Who decides where it goes |
|---|---|
| server control | the server, with orders |
| client control | a player's own client |
| no control | nobody, it stays where it is |

Your own character is normally under client control. So **your client moves you itself** and tells the server about it. Characters of the game are under server control. Interpretation: a knock-back or a scene can take your control away for a moment.

## What your client sends

The client does not send your position all the time. It keeps a second, imagined copy of you. This copy just goes on as the last message said. The client compares it with the real you and sends a new message only when they differ too much (`0x8111b0`):

| Reason | When | Not more often than every |
|---|---|---|
| you stopped | at once | 0.1 |
| you are somewhere else than expected | more than 0.2 units away, turned by more than 45 degrees, or a change of speed by more than 1 | 0.2 |
| time passed | you are still moving | 1.5 |
| your kind of movement changed, for example from walking to falling | at once | |

The times are most likely seconds. If you stand still, nothing is sent.

This is a clever trick. Walking in a straight line costs almost nothing, and the others still see you in the right place, because their clients do the same sum.

A message holds your place, the way you look, your speed, how you turn, the kind of movement, and the time since the last message. It also says if you stopped.

## Other players

The same message comes back for the other players (`0x63e1e0`). The client uses it only for characters that are not you and that are under client control. It **ignores such a message about your own character**. So the server cannot correct you with it and has to use another one.

## Kinds of movement

There are eight: normal, falling, swimming, diving, flying, climbing, knocked back, and dead. Each has its own rules for how the body stands on the ground. For climbing, the message also names the climbing area.

## Orders from the server

The server moves a character with an order, called a move task (`0x814ba0`). It holds the place where the move starts and one of these tasks:

| Task | What it does |
|---|---|
| wait | stay for a time |
| path | follow a line of points |
| track | follow someone |
| rotate | turn |
| jump, ballistic, knock up | fly through the air |
| set position | be somewhere else |
| formation, link | stay together with others |
| animated | move with an animation |
| active dodge | dodge out of the way |
| ground align | stand right on the ground |
| list | several tasks, one after the other |

Dodging is interesting here: your client only asks for it and names the direction. The server sends the task.

There are two more messages: one to stop (`0x814ec0`) and one to be at a certain place (`0x8146d0`).

## Corrections you do not see

When the server says that a character is somewhere else, the client looks at the distance (`0x80e710`):

- **Less than 3 units:** it takes the difference and removes it little by little, in about a third of a second.
- **More:** it puts the character there at once.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server passes on the movement messages to the players nearby.
- Between two messages a character just goes on as before. So a server must do the same sum, or it will have old positions, for example when it checks the distance for an ability.
- To move a player against their will, the server needs a move task, a stop, a set position or a teleport. Sending back a movement message does nothing.

**What the server should check:**

- The distance since the last message fits the speed that this character can have now, with its sprint, mount and effects. Some room is needed for a slow connection.
- The time in the message fits the server's own clock.
- The kind of movement makes sense at this place.
- The way is not blocked. If a check fails, the kind answer is to put the player back, because a slow connection can look like cheating.
- A player who is under server control, or dead, sends no movement of their own.

## Still open

- How the client finds the ground and the walls.
- Which speeds are set where.
- When exactly the control changes between client and server.

The layouts of the messages are in [`protocol/PASSBLOB.md`](../protocol/PASSBLOB.md).
