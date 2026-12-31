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

Eight parts of the tree have a top entry where they begin. These entries have types of their own, 101 to 104 and 106 to 109. The client searches all tags for such an entry once and then remembers it (`0xfaea70` and `0xfaed40`, read).

## What you have

Your character has one long row of yes-or-no marks, one for each tag. If the mark is set, you have the tag (`0xfaf420` and `0x53a360`, read).

So finding a piece of lore, earning an achievement and getting a mount are the same thing to the client: one mark is set.

The server sends a message when a mark is set (`0xe82450`, read) or taken away (`0xe824a0`, read). With a new tag comes a time. If it is not zero, the client stores it with the tag.

When you enter the game or change the place, the server sends the whole row at once, inside the full description of your character (`FullPlayerCharacterIIR`, field `character_tag`). The times are in a list of their own, and only for some tags. In our captures the message for a single new tag never came before this description.

Because the marks belong to the character, the client can also look at the marks of another character, and compare. This works only while that character is loaded in your client. If it is not, every tag counts as locked for it (`0xfaf460`, read).

## The lore in the files

The tree of tags is one record in the game's data (type 1000108). We read all of it: 4,773 entries, and the highest number is 9468. 1,271 of them are lore: 163 headings and 1,108 pieces to find. All but three pieces have a text.

| Heading | Pieces |
|---|---|
| The Bestiary | 279 |
| Global | 277 |
| Tokyo | 145 |
| Solomon Island | 104 |
| Events | 94 |
| Issues | 86 |
| Transylvania | 65 |
| Valley of the Sun God | 55 |
| Sidestories | 3 |

The files do not say which of these players could really find.

## Lore that lies in the world

A piece of lore in the world is an object named "Lore". When the server tells the client about it, the message can hold the number of the piece it gives (field `lore_item_effect`).

We tested this in 62 recordings:

- 5,281 of these messages held a number, and every one was the number of a piece of lore. 204 messages held none. We do not know why.
- Players in the recordings were given 119 pieces. For 114 of them, such an object with the same number had been shown before.
- 318 pieces were seen in two or more recordings, and 317 of them always lay in the same place.

So we know where 522 of the 1,108 pieces lie. The others may lie where no player in these recordings came near, drop from creatures, or belong to events.

The table [`lore_places.csv`](lore_places.csv) lists them with map, title, piece and position. **It gives away where the lore is.** It has 540 rows, because 17 pieces were seen on more than one map. Seven rows have the map number 0: for these we do not know the map. The last column says in how many recordings the piece was seen there; many were seen in only one.

## How a creature drops lore

A player on Discord told us that creatures with a lore drop have a hidden ability, and that it tests a value called "Rnd". The game's data fits this. We counted it in all ability records that we can read (29,351; 10 could not be read).

Value 520 of a character is called `e_Rnd`. There are 63 abilities named "XX Drop Lore". All of them start the same script, 9240079, and each gives it the number of a different piece of lore. 55 pieces belong to The Bestiary, under a kind of creature such as Zombies, Mummies or Golems. The other eight belong to the event Samhain 2016.

41 of the 63 have a condition: they work only if the value 520 is below a limit. The other 22 have no condition.

| Limit | 5 | 10 | 15 | 20 | 25 | 30 | 50 | none |
|---|---|---|---|---|---|---|---|---|
| Abilities | 2 | 15 | 1 | 11 | 4 | 4 | 4 | 22 |

If the value is a new random number from 0 to 99 each time, the limit is the chance in percent. This is an interpretation. The server makes the number, and we have not seen how.

Four more abilities are named "XX Drop Lore On Death". They have no condition.

The value is not only for lore. 253 abilities have a condition on it.

**What we do not know:** which creatures have these abilities. The heading of the piece is a strong hint, but not a proof. We also do not know what decides about the 22 without a condition. The chance may be tested in another place.

That the condition means "below" comes from the data. One ability does one thing below 33 and another above 66, which makes sense only this way.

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

The client keeps a list of tags that you have not looked at yet (`0xfafc50`, read). Looking at one takes it off the list, and this sends nothing to the server (`0xfafd00`, read).

## Opening and listening

When you open a tag, the client picks the window from the type: achievements, their parts, seasonal achievements and lore open the same window. Tutorials open another one, and so does a type 42, if it is not hidden. For all other types nothing opens (`0xfae070`, read).

Tutorials can also open by themselves, but only once. The client checks the mark. If it is not set, the client sets it itself, tells the server, and shows the tutorial. It does not wait for an answer (`0xfae020` and `0xfadf50`, read).

Lore can be read out to you. The client makes the name of the sound file from the language and the number of the tag, stops the sound before it, and loads the new one (`0xfae2c0`, read). Playing uses the sound that is already loaded, and does not check if it belongs to the same tag. Only when there is none does it load one (`0xfae5c0`, read). Pausing a second time goes on with the sound (`0xfae690`, read), and stopping fades it out (`0xfae760`, read).

Choosing a title sends the number of the tag to the server (`0xfadfc0`, read).

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- A full row of marks when a character enters the game, and a message for each change after that.
- The numbers of the tags from the game's own data. The server needs the same data.
- The values that the counters use. They are ordinary values of the character.

**What the server should check:**

- It sets a mark only for something it saw itself, such as a character standing at a piece of lore. The client never has to ask for one, except that it reports a tutorial as shown. It has then set that mark in its own copy already, so the server should store it too.
- A title, pet, mount or teleport can be used only when its mark is set.
- Rewards for an achievement are given once, at the moment the mark is set.

## Still open

- What the rank of a tag means.
- Whether the list of new tags survives a restart.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
