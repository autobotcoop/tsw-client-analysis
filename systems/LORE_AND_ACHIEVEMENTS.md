# How lore, achievements and collections work

A plain-English description of lore, achievements, titles, pets and mounts in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## One big tree

The client calls all these things "tags", and keeps them in one tree. The tree comes from the game's data, so it is the same for everyone. Each tag has a number, a type, a parent and perhaps children (`0xfaff70` and `0xfb0010`, read).

| Type | What it is | Type | What it is |
|---|---|---|---|
| 1 | achievement | 7 | seasonal achievement |
| 2 | lore | 8 | mount |
| 3 | title | 9 | teleport |
| 4 | tutorial | 11 and 13 | groups of achievements |
| 6 | pet | 12 and 14 | parts of an achievement |

Each kind of tag has a top entry where its part of the tree begins (`0xfaea70`, partly read).

## What you have

Your character has one long row of yes-or-no marks, one for each tag. If the mark is set, you have the tag (`0xfaf420`, read; `0x53a360`, partly read).

So finding a piece of lore, earning an achievement and getting a mount are the same thing to the client: one mark is set.

The server sends a message when a mark is set or taken away. With a new tag comes a time. If there is one, the client stores it with the tag (`0xe82450`, partly read).

Because the marks belong to the character, the client can also look at the marks of another character near you, and compare (`0xfaf460`, partly read).

## What a tag knows

Every one of these functions first checks that the number is a real tag. Then it reads one thing:

| Question | Function, all read |
|---|---|
| icons | `0xfaedc0`, `0xfaee60` |
| colours for the background and the text | `0xfaef00`, `0xfaefc0`, `0xfaf080`, `0xfaf140` |
| rank | `0xfae7f0` |
| achievement points | `0xfae890` |
| a mission it belongs to | `0xfadde0` |
| a picture or another medium | `0xfade80` |
| type of mount | `0xfb0200` |
| waiting time of a teleport | `0xfb0270` |
| a special camera view | `0xfb0190` |

Some tags are hidden (`0xfaf570`, read). They are left out when the client lists the children of a tag. Some tags belong to one faction only. A tag without a faction is for everyone (`0xfaf4f0`, read).

## Counting

An achievement such as "do this 100 times" has no counter of its own. The tag names one of the character's values and a target number (`0xfaf6b0` and `0xfaf750`, read). To show how far you are, the client reads that value of your character (`0xfaf7f0`, read).

So the server only has to keep the value up to date, and the window is right by itself.

## New entries

The client keeps a list of tags that you have not looked at yet (`0xfafc50`, read). Looking at one takes it off the list (`0xfafd00`, partly read). Nothing about this is sent to the server in the part we read.

## Opening and listening

When you open a tag, the client picks the window from the type: achievements and lore open the same window, tutorials another one (`0xfae070`, partly read).

Tutorials can also open by themselves, but only once. The client checks the mark. If it is not set, it shows the tutorial and tells the server (`0xfae020` and `0xfadf50`, partly read).

Lore can be read out to you. The client makes the name of the sound file from the language and the number of the tag, loads it and plays it. It can pause, and it fades out when you stop it (`0xfae2c0`, `0xfae5c0`, `0xfae690` and `0xfae760`, partly read).

Choosing a title sends the number of the tag to the server (`0xfadfc0`, read).

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- A full row of marks when a character enters the game, and a message for each change after that.
- The numbers of the tags from the game's own data. The server needs the same data.
- The values that the counters use. They are ordinary values of the character.

**What the server should check:**

- It sets a mark only for something it saw itself, such as a character standing at a piece of lore. The client never has to ask for one, except that it reports a tutorial as shown.
- A title, pet, mount or teleport can be used only when its mark is set.
- Rewards for an achievement are given once, at the moment the mark is set.

## Still open

- How the marks are sent when you enter the game.
- What the rank of a tag means.
- Whether the list of new tags survives a restart.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
