# How player against player works

A plain-English description of PvP in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: kinds of matches, signing up, joining and leaving, the stages of a match, scores, and the numbers for the whole world.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Two kinds of PvP

- **Matches:** short games with a start, an end and a winner. The client calls them minigames. It knows four types: annihilate, conquest, capture the flag, and faction against faction.
- **The big battle** that never really stops. The client calls it massive PvP, and it has messages of its own for scores, areas and queues.

There are up to three sides: red, blue and green. Interpretation: one for each of the three secret societies.

One object in the client holds everything about your queue and your match. The interface only reads from it.

## Signing up

You pick a map and your roles, and say if you bring your team. The client sends this to the server (`0x4ecff0`, read).

Before that, the client decides if the sign-up button works (`0xb8a1a0`, read):

1. One check on your character always allows it. Interpretation: this is for game masters.
2. The place you are in must not forbid it.
3. Your character must have earned a certain mark.
4. A certain value of your character must be 0.
5. For one certain map, you must not have a certain effect on you. Interpretation: this is a waiting time after leaving.

Leaving the queue names the map (`0xb8a2e0`, read).

## Joining and leaving

When a match is ready, the client asks you to pick a role. If you join, it sends the role and the number of the match. Just before that it already takes over the offer as its own match, without waiting for an answer (`0x4ed340`, read).

Saying no and leaving a running match use the same code (`0xb8a490` and `0xb8a330`, read). It looks at whether there is an offer you have not answered yet. If there is, it leaves that one; if not, it leaves the match you are in (`0x4ed1f0`, read).

## The stages of a match

| Number | Stage |
|---|---|
| 0 | no match |
| 1 | waiting for players |
| 2 | warm-up |
| 3 | running |
| 4 | over |

The interface asks for the stage, the type of the match and the winning side. All three are simply read from the match object (`0xb8aeb0`, `0xb8ab90` and `0xb8aef0`, read). At the end you are told if you won, lost or drew, or if there was no result.

**The clock** is worked out by the client. It knows when the match started and how long it lasts, and takes away the game's own time. When the time is over, it answers -1 (`0x4ed5d0`, read).

## Scores

- Every side has two scores (`0xb8abd0`, read).
- Every player has two scores as well. The client adds them up for a side when the interface asks for a total (`0xb8acc0`, read).
- Because the server sends scores in groups, the object also remembers the time of the last update (`0xb8ac70`, read).

For matches with zones to capture, a message lists the zones, their names and who holds them.

## Numbers for the whole world

The PvP window also shows numbers for the whole world, such as who holds what. The client asks for such a number by its name and two more numbers, and keeps the answer. If it has the answer already, it does not ask again. Until the answer is there, it sends the question each time (`0x504ab0` and `0x504a30`, read).

Some of these numbers are the same for all dimensions, and others are different in each one.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server puts the players together, offers the match, and sends the stages, the scores and the end.
- The client counts the clock down by itself. So its time must agree with the server's, and the server decides when the match is over.

**What the server should check:**

- The player may sign up for this map, including the waiting time after leaving.
- A yes or no belongs to an offer that is still open, and the role is one the player chose.
- The player is really in the match they want to leave. The client counts itself in as soon as the player says yes, so the server must say so when that did not work.
- Scores and captured zones come only from what the server saw happen.
- Rewards are given once, and only to players who took part.

## Still open

- What the two scores mean in each type of match.
- How players are put together, which the server decides.
- Which map has the extra rule for signing up.
- How the big battle counts its points.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
