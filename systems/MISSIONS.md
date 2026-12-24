# How missions work

A plain-English description of missions in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: what a mission is made of, how many you can have at once, when one is available, pausing, progress, rewards and cooldowns.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Seen in captures** means that we counted it in our own recordings of the game's network traffic. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## What a mission is made of

The client's own message descriptions show three levels:

| Level | Name in the client | What it holds |
|---|---|---|
| Mission | main quest | type, difficulty, rewards, cooldown, the mission before and after it, its first and last step |
| Step | quest | its place in the mission, how often it can be repeated, its own rewards, sometimes a picture or sound |
| Goal | quest goal | what to do, and in which phase of the step it belongs |

There are 16 kinds of goal, such as finding or defeating a character, reaching a place, talking to someone, using or collecting an item, and using an object in the world.

The client keeps two separate records: the missions you have now, and a journal of what you have done.

## How many missions you can have

Every mission type belongs to one of six groups, and each group has a limit. The numbers come from a table in the program and the groups from the code that fills them (`0x9aede0`, read).

| Group | Mission types | Limit |
|---|---|---|
| 1 | story | 1 |
| 2 | action, sabotage, investigation, lair, repeated story | 1 |
| 3 | item, massacre | 3 |
| 4 | PvP | 3 |
| 5 | group, raid, scenario | 1 |
| 6 | challenges: daily, weekly and the ones that count other challenges | 20 |

When the interface asks whether a new mission would push out an old one (`0xf718f0`, read), the client finds the new mission's group and answers yes if you already have as many as the limit (`0x9b14a0` and `0x9b1590`, read).

The last group is also how the client tells a challenge from a normal mission (`0x6a16c0`, read).

If something has to go, the client shows a question (`0x9afd00`, read). The wording depends on whether there is one mission that could go or several to choose from. While a cutscene plays, the client shows no question and answers "no" by itself.

## When a mission is available

The client checks these things in order (`0x6a0ca0`, read):

1. **Is it known?** A mission that is not in the client's list of missions is only reported as an error. It then counts as available, and the other checks are skipped.
2. **Can it be done again?** It must not be on cooldown, and its steps must not have reached their repeat limit. This check is skipped for a mission you have now or have paused.
3. **Is the one before it done?** If the mission follows another one, that one must be completed.
4. **Extra condition.** Some missions have a small script with a condition of their own. It is only checked when the caller asks for it.

A game master passes checks 2 to 4 even when they fail.

When you accept a mission (`0xf71d90`, read), the client first looks for a mark that says the mission may need extra content. If it has one, the mission's script decides. If the script refuses, the client opens the shop, or does nothing if you have that content already. In all other cases it passes the mission and its giver on.

Interpretation: these checks let the client show the right thing. The server most likely makes its own checks.

## Active and paused

- **Active** (`0xf73dc0`, read): the mission is among the ones you have now.
- **Paused** (`0xf73e20`, `0x6a4400` and `0x6a4350`, read): you do not have it now, but the journal knows it and it was not finished. Finished means that the last step in the journal is the mission's final step and did not fail.

So a paused mission is not stored with a "paused" mark. The client works it out from the two records.

## Progress

The server sends a message for each change to a goal. The client finds the step and the goal, and then does one of four things (`0x69fc60`, read):

| Number | What happens |
|---|---|
| 1 | the goal is finished: its count is set to the full amount |
| 2 | its count changes by the amount in the message |
| 3 | the step moves to another phase |
| 4 | a time for the goal is set, counted from now |

For 1 and 2 the client also shows a message on the screen, but not for challenges.

Seen in captures: 790 times number 1, 262 times number 2, 175 times number 3 and once number 4. The change in number 2 was always 1.

## Rewards

- A message lists what you get: items you always get, and items you choose between. It also says how much inventory space is needed, and how many rewards are still waiting.
- When you choose, the client sends back two numbers: which reward, and which choice (`0xf721f0`, read).

## Cooldowns

A message holds a list of missions, a time and one of four kinds of change (`0x73b000`, read). The numbers are those in the message; the client takes 1 off before it uses them. What the client does with each kind (`0x6a0960`, read):

| Kind | What happens |
|---|---|
| 1 and 3 | the cooldown of the mission is removed |
| 2 | a cooldown is added that ends that much time from now |
| 4 | a cooldown that is there already gets a new end, that much time from now; without one, nothing is added |

We found no difference between 1 and 3 here.

Seen in captures: kind 2 came 41 times, always right after a change to the journal, with times from 28,800 to 604,800. Read as seconds, that is 8 hours to 7 days. Kind 1 came 13 times and kind 3 twice, both with time 0. Kind 4 never came.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- Every step, count and cooldown comes from the server. The client only shows them.
- It works out "paused" by itself, so the list of missions and the journal must agree.

**What the server should check:**

- The mission can be started: the one before it, the cooldown, the repeat limit and the extra condition.
- The limit for each group of missions. The numbers in the table above are the ones the client uses.
- The character is really at the mission giver.
- A goal was really reached. The client should never be the one to say so.
- The chosen reward is one that was offered and is still waiting, and it is given only once.

## Still open

- Why two kinds of cooldown change, 1 and 3, do the same.
- How missions are shared with a team.
- How the mission markers on the map are chosen. One part is known: for a goal in another place, the marker stands at an exit, see [finding a way](PATHFINDING.md).
- How the mission giver's list is built.

The layouts of the messages are in [`protocol/proto/LAYOUTS.md`](../protocol/proto/LAYOUTS.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
