# How teams, raids and cabals work

A plain-English description of playing together in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: teams, votes, raids, the group finder, and cabals with their ranks and bank.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## The short version

The client keeps a copy of who is in your team, raid and cabal. It uses that copy to decide which buttons to show. Every change is a request to the server, and the copy changes when the server says so.

## Teams

Each of these buttons passes one request on to the client's team object, with the other character's number:

| Button | Function |
|---|---|
| invite someone | `0xb96410`, read |
| ask to join someone | `0xb959d0`, read |
| accept or refuse an invitation | `0xb95870` and `0xb958a0`, read |
| make someone the leader | `0xb96440`, read |
| remove someone | `0xb96470`, read |
| leave | `0xb96630`, read |

Someone is in your team when their number is in the team's member list (`0x4fe850`, read).

### A mark that changes the rules

The team record has a mark that changes what you can do:

- **Without the mark** you can leave the team (`0xb965c0`, read).
- **With the mark** the client does not let you leave this way. Instead you can start a vote to retreat, if the place you are in allows it (`0xb96660`, read).

Interpretation: the mark is set for teams that were put together for an instance, for example by the group finder.

### Voting someone out

You can start a vote against someone if it is not yourself and they are in your raid or, outside a raid, in your team (`0xb964a0`, read). The client repeats this check, then passes on the character and the reason you typed (`0xb96540`, read).

## Raids

A raid is a list of teams. The client holds it in one shared object, separate from the team. Someone is in your raid when one of those teams lists them (`0x507dc0`, read).

The raid leader can invite and remove characters, move someone to another team, or swap two people. Moving takes two clicks: the client first remembers who you marked, and then uses that when you pick the place.

Other players can also ask to swap. This has a message of its own.

## The group finder

1. You choose activities and one or more roles: tank, healer or damage.
2. The client checks if you meet the requirements. If not, it shows a text with the reason. One character value, when set, makes the client skip this check (`0xfdd2b0`, read).
3. The client sends the activities and the roles in two separate requests. Signing up packs the activities into four numbers of 32 yes-or-no marks each, so only activities numbered 0 to 127 can be sent. It also remembers the roles, but does not send them (`0xfdc6d0`, read). The roles go out on their own, packed into one number (`0xfdce00`, read). Signing up does nothing while the client already counts you as signed up (`0xfdd150`, read).
4. When a group is found, everybody is asked if they are ready. The answer also says if you pressed the button or if the time ran out.

Cancelling does one of two things (`0xfdd080`, read):

- If you are in a team that someone else leads, and no group has been found yet, the client makes you **leave the team**.
- Otherwise it takes you out of the group finder.

Interpretation: the leader signs up the whole team, so a member can only step out by leaving.

For the harder dungeons the client looks for a mark on your character that shows you have earned access. Nightmare dungeons need one certain mark, and elite dungeons need any one of four (`0xfc1120` and `0xfc11c0`, read).

## Cabals

In the code a cabal is called a guild. Its ranks come from a table in the game's data. It depends on the cabal's form of government, and each rank has a set of permissions (`0x5025f0`, read). The ones we have found:

| Permission | Number of the mark | Function |
|---|---|---|
| invite | 0x2 | `0xfc8690`, read |
| remove | 0x4 | `0xfc8a10`, read |
| promote | 0x8 | `0xfc87a0`, read |
| demote | 0x10 | `0xfc8880`, read |
| take from the bank | 0x8000 | `0xfc8960`, read |

For promoting, demoting and removing, the other person must be in your cabal and must not be you. For inviting, they must not be you and not be in it, and the client must know them: either their character is loaded in your client, or they are on your friends list and carry a certain mark there (`0xfc8cb0`, read). Interpretation: the mark means that they are online.

The client looks only at **your** rank here. It does not compare it with the rank of the other person, so the server has to decide whether you may promote someone above you.

A cabal has a bank for money: putting in and taking out are requests with an amount (`0xbb2860` and `0xbb28e0`, read). These two functions only check that you are in a cabal. They do not check your rank or the amount before they pass the request on. There is also a log of the bank, of members who came and went, and of changes to the government. The client asks for it page by page.

A cabal also earns renown, a kind of shared progress with a ranking list. It has to be unlocked first.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- Its copy of the team, raid or cabal changes only when the server says so. So every member must be told about every change.
- The server sets the mark for teams that must vote.

**What the server should check:**

- The sender is the leader for everything that only a leader may do.
- An answer to an invitation belongs to an invitation that is still open.
- A vote is allowed, and every member votes only once.
- The requirements and roles for the group finder, again and for every member.
- The rank of both people in a cabal. As said above, the client looks only at the one who asks.
- Money and items in the cabal's bank, as on the page about trading.

## Still open

- Who sets the mark on the team, and when.
- The other permissions of a rank.
- How loot is shared: there are messages for the loot rules, but we have not read that code.
- What renown gives a cabal.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
