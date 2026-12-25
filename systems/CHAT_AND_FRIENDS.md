# How chat, friends and the ignore list work

A plain-English description of the social parts of the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Two ways to talk

- **The chat server** carries the channels and private messages. It is a server of its own, and the game server only tells the client where it is. How the client talks to it is in [`PROTOCOL.md`](../protocol/PROTOCOL.md).
- **Talking to people around you** goes through the game server, because only that server knows who is near. Such a message also carries a mood.

A private message started from the friends window goes to the same place as one you type (`0xfc8530`, read). The client builds the line for the chat window, with a name you can click, and gives the text to the chat part (`0x5aa800`, read).

Commands that you type are taken apart by the client first. It knows a tree of commands and their parts. Then it sends the result to the game server, together with the line as you typed it.

## Friends

The server keeps your list of friends and sends it. The client holds a copy.

| Action | How | Function, all read |
|---|---|---|
| add a friend | sends the name | `0xfc8090` |
| remove a friend | sends the name | `0xfc80f0` |
| meet up | sends the number of the character | `0xfc84e0` |
| can I add them? | not yourself, and not on the list yet | `0xfc8570` |
| can I remove them? | not yourself, and on the list | `0xfc8620` |
| which dimension are they in? | looked up in the list | `0xfc85e0` |

The numbers at the top of the window come from different places. The total of friends is read from the list itself (`0xfc8080`, read). The friends who are online and the members of your cabal are counted by the interface (`0xfc6ec0`, `0xfc6f20` and `0xfc6f80`, read).

## Meet up

Seen in captures: **the one who asks is the one who travels.** The other person gets a question and answers yes or no (`SignalMeetUpRequest`, then `SignalMeetUpAccept` or `SignalMeetUpDecline`). After a yes, the server teleports the one who asked.

We saw nine requests. Eight ended with a teleport and one was refused. In seven of the eight the teleport came within half a second, too fast for an answer by hand. Interpretation: in some cases, perhaps inside a team, nobody is asked.

## Who can be invited

The window shows a button only when it makes sense. For a team invitation (`0xfc8b90`, read):

1. It is not yourself.
2. The client can tell that the other person is there. They are near you, or your cabal or friends list shows them as online (`0xfc8cb0`, read).
3. You have no team, or you lead it and they are not in it yet.

To remove someone, you must lead the team and they must be in it (`0xfc8c20`, read).

The buttons for the cabal pass their request to the cabal part of the client (`0xfc8220`, `0xfc8260` and `0xfc8300`, read). Only removing someone goes directly to the server (`0xfc82a0`, read).

## The ignore list

The ignore list is different from the friends list. **It lives on your own computer.** Each time it changes, the client writes the whole list to a file (`0x833170`, read). We found no message that sends it to the server.

It holds names and not numbers, in small letters, so it does not matter how you write a name (`0x832e00`, read). Before a name goes on the list, the client checks that it can be a name at all. If not, it shows a message and the list stays as it is (`0xfc8340`, read). You cannot ignore yourself, or the same name twice (`0xfc8af0`, read).

Interpretation: the messages still reach your client, which then hides them. And if you play on another computer, the list is not there.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- A chat server next to the game server, and a message that says where it is.
- The whole list of friends at the start, and a message for each change after that.
- For a friend: if they are online, and in which dimension.

**What the server should check:**

- The name of the sender comes from the server and never from the message.
- Texts have a sensible length. The chat window understands links and colours, so a server should take such marks out of what players type.
- Nobody can send too many messages or invitations in a short time.
- An ignore list on the server as well would be kinder, because then the messages are not even sent.

## Still open

- How the chat channels are made and joined.
- What the mood does.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
