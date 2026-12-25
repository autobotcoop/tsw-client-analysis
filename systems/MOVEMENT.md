# How moving around works

A plain-English description of movement in the client (`TheSecretWorldDX11.exe`), in our own words: who decides where a character is, what your client sends, and how the server moves the others.

How to read it: **Read** means we read the decompiled code and the machine instructions in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. A function named on this page is read, unless the text says "partly read".

## Who is in control

Everything that can move has a "vehicle" in the client, even a person on foot. A vehicle is in one of three states:

| State | Who decides where it goes |
|---|---|
| server control | the server, with orders |
| client control | a player's own client |
| no control | nobody, it stays where it is |

No message simply says "you have control now". The client works it out from what it knows (`0x8124b0`), and takes the first line that fits:

| Order | When | State |
|---|---|---|
| 1 | a "no movement" condition is on the character | no control |
| 2 | the character is dead, or has a move task from the server, or is not a player | server control |
| 3 | it is your own character, and the camera or the screen does not allow you to steer (partly read) | no control |
| 4 | everything else, so you and the other players | client control |

So **your client normally moves you itself** and tells the server about it. A move task takes your control away, and you get it back when the task is done (`0x811b10`, partly read). This is how a knock-back or a dodge works.

## What your client sends

The client does not send your position all the time. It keeps a second, imagined copy of you. This copy just goes on as the last message said. The client compares it with the real you and sends a new message only when they differ too much (`0x8111b0`):

| Reason | When | Only if the last message is older than |
|---|---|---|
| you stopped | you stopped moving or turning | 0.1 |
| you are somewhere else than expected | more than 0.2 units away, turned by more than 45 degrees, or a change of speed by more than 1 | 0.2 |
| time passed | you are still moving or turning | 1.5 |
| your kind of movement changed, for example from walking to falling | at once | |
| the client has no valid last message, for example after a stop | at once | |
| another part of the client asks for it, for example when it stops your character | at once | |

The times are most likely seconds. If you stand still, nothing is sent for this. **While a cutscene runs, nothing is sent at all**, not even when another part of the client asks for it.

This is a clever trick. Walking in a straight line costs almost nothing, and the others still see you in the right place, because their clients do the same sum.

A message holds:

- your place and the way you look,
- your speed, and a second speed that is used only while you fall,
- how fast you turn,
- the kind of movement, and the climbing area if there is one,
- the time since the last message,
- if you are moving or not.

## Other players

The same message comes back for the other players (`0x63e1e0`). The client uses it only for characters that are not you and that are under client control. It **ignores such a message about your own character**. So the server cannot correct you with it and has to use another one. It also ignores the message for another player who is dead or has a move task at that moment.

The new place goes through the same soft correction as below. If the other player walks in the normal way, the message also stops some actions of that character. Interpretation: these are actions that moving breaks off.

## Kinds of movement

There are eight: normal, falling, swimming, diving, flying, climbing, knocked back, and dead. Each has its own rules for how the body stands on the ground. If a message names a climbing area that this place does not have, the client writes an error into its log and goes on.

## How fast you are

The speed is worked out in the client (`0x80fd00` and `0x810070`, both partly read), in three steps.

1. The basic speed comes from the game's data. A "movement set" (type 1010503) holds a speed for walking, running, sprinting, going backwards, going sideways and charging, and also how fast you turn and jump (`0x5533a0`, partly read). The state, the substate and the mount of the character decide which set is used (`0x53e5e0`, partly read).
2. For a sprinting player the speed can come from a setting instead (`0x5e7ae0`). There are six sprint levels, each with an ability that you must have. The client takes the highest level you have. Without any, you sprint only as fast as you run.
3. The result is multiplied by the effects on you, see below.

| Set for people, when nothing special happens | Speed |
|---|---|
| walk, also backwards and sideways | 1.24 |
| run, also sideways | 4 |
| sprint, as the set has it; for your own sprint see step 2 | 6 |
| charge | 20 |

Interpretation: this is the set of the players too; we went by its name. Sprint levels 1, 2 and 3 are 6, 6.5 and 7 in our copy of the data. Levels 4 to 6 have no speed there. The unit is most likely metres in a second.

The effects:

- The run speed (value 1085) counts in ten-thousandths, and it can never be more than its own highest value (1086) (`0x9981e0`).
- There is one factor for every situation (value 240, `0x9981a0`), and one that does not count while you are fighting (value 241, `0x998260`; that the two left-out states are fighting is an interpretation).
- Of several effects that slow you down, only the strongest counts (`0x998ee0`, partly read). It never makes you slower than a twentieth.
- Running backwards is half as fast, by a setting. If you are already slowed to half or less, this is left out.
- At the end the speed is cut at 100. A second limit, 100 times the basic speed, is in the settings (`MaxMovementModifierRate`), so in practice it does nothing.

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

A character has only one task. A new one throws the old one away (`0x810b80`, partly read). If the client does not know the character, the task is thrown away too, and nothing is kept for later.

Dodging is interesting here: your client only asks for it and names the direction. The server sends the task.

There are two more messages:

- **Stop** (`0x814ec0`). It can name a place. Without one, the character stops where it is. It is ignored for a character under no control.
- **Set position** (`0x8146d0`). It names a place. The direction is optional, and so is a stop after it. It works in all three states, also for your own character.

## Corrections you do not see

When the server says that a character is somewhere else, the client looks at the distance (`0x80e710`). This is the same for a message about another player, a move task, a stop and a set position:

- **Less than 3 units:** it keeps the difference and removes it little by little, in about a third of a second.
- **3 units or more:** it puts the character there at once.

There is an exception for your own character while you steer it (`0x80c0f0`, partly read). If you stand still, a small difference is not removed. If you move, it is removed only until about 1 unit is left.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server passes on the movement messages to the players nearby.
- Between two messages a character just goes on as before. So a server must do the same sum, or it will have old positions, for example when it checks the distance for an ability.
- To move a player against their will, the server needs a move task, a stop, a set position or a teleport. Sending back a movement message does nothing.
- A move task needs an end. Until then the player cannot steer.
- A correction of less than 3 units may not work fully on the player's own client. So do not expect that both sides have exactly the same place after it.

**What the server should check:**

- The distance since the last message fits the speed that this character can have now, with its sprint, mount and effects. Some room is needed for a slow connection.
- The time in the message fits the server's own clock.
- The kind of movement makes sense at this place.
- The way is not blocked. If a check fails, the kind answer is to put the player back, because a slow connection can look like cheating.
- A player who is dead or has a move task should not steer. A movement message at that moment is a late one, or wrong.
- No message for some time is normal. The player can stand still or watch a cutscene. It does not mean that the connection is lost.

How the client finds the ground and the walls has its own page: [the ground and the walls](COLLISION.md). So has [finding a way](PATHFINDING.md). How the client keeps time and makes others move smoothly: [time and smooth movement](TIME_AND_SMOOTHING.md).

## Still open

- Which movement set belongs to which state, as a list.
- Which states of the camera and the screen take away your control. The states of the character are on the page about [states](CHARACTER_STATES.md).

The layouts of the messages are in [`protocol/PASSBLOB.md`](../protocol/PASSBLOB.md).
