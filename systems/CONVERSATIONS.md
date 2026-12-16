# How talking to characters works

A plain-English description of conversations in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version: who you can talk to, how a conversation starts and ends, topics, voices, and how the same system runs the computer puzzles.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Who you can talk to

A character has something to say when two of its values agree: one value is not zero, and one certain mark in another value is set (`0xb362e0`, read).

When such a character, or one that gives missions, comes near you, the interface makes a small window for it and hides it when you leave. The window only reacts when you are closer than 5 units and not in combat.

## Starting

The conversation starts by itself: as soon as you are close enough, the window asks to start it. The client checks that the target is a character that it knows, and then sends the server a message with that character's number (`0xa47670`, read).

The server answers with:

- a message that opens the conversation;
- the list of topics;
- for each topic, how far you have already gone in it.

## Topics

A topic is a line you can click. Most topics have several parts, and each click plays the next one. The "how far" numbers tell the window which topics are used up, so it can show them differently. They come from the server, so the game remembers them between visits.

There are two ways to ask for a topic:

| Way | What is sent | Function |
|---|---|---|
| choose | the topic's place in the list | `0xa47880`, read |
| jump | the character, the topic's place in the list, and which part of it | `0xa47920`, read |

The conversation window uses the second one. That is why you can play an earlier part again.

Both also store which character you asked last. The client uses this to tell its own conversation from others: a text only goes on to the voice code when it comes from that character (`0xa479c0`, partly read).

## Text and voice

The spoken text arrives in a message of its own. If the text is empty, the client ignores it and only writes a line to its log (`0x792e80`, partly read).

When there is text, the client shows it and starts the voice. While a voice plays, the character can change to another animation (`0xa46e20`, partly read). The window is told when a voice starts, finishes or is cut off, so it can mark the topic that is playing.

## Ending

When the conversation ends, the client sends a message that closes it. If that character was also the stored one, the client forgets it (`0xa47760`, read).

## The same system in other places

The message names in the client show an older word, "knubot", for a character that answers by script. The same messages are used for:

- **computer puzzles**: what you type on a computer in the game is sent as an answer in a conversation, and closing the computer sends the same closing message;
- **trading with a character**: there is a pair of messages to start and finish a trade inside a conversation. We have not found out if the game still uses them.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server opens the conversation, sends the topics, and remembers how far the player has gone in each one.
- It asks for a topic by its place in the list. So the server must remember which list it sent.

**What the server should check:**

- The player is close enough to the character. The client asks by itself when it is near, but the server should not rely on that.
- A conversation with this character is open.
- The topic and the part exist and are allowed for this player. The client can ask for any part by its number.
- Anything that a topic gives or starts happens only once.
- Typed answers have a sensible length and are treated as plain text.

## Still open

- How the server chooses the topics, for example after a mission. The client is only told the result.
- Where the mission list in the same window comes from.
- What the two values for "has something to say" are used for elsewhere.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
