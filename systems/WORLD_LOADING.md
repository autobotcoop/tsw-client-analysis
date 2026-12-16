# How you get into the world, and from one place to another

A plain-English description of logging in, loading a place and teleporting in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version.

How to read it: **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are partly read.

## The client always knows which step it is in

One part of the client, called flow control, holds a number for the step you are in. Each step has a name in the program (`0x426810`):

| Step | Name in the client | What happens |
|---|---|---|
| 0 | IntroVideo | the film at the start |
| 1 | LoggedOut | the login window |
| 2 | ConnectingToUniverse | connecting to the first server |
| 3 | WaitingForUniverseAuthentication | waiting for the answer to name and password |
| 4 | ConnectingToTerritory | connecting to the player server |
| 5 | WaitingForTerritoryAuthentication | waiting for its answer |
| 6 | WaitingToEnterGame | the character window |
| 7 | WaitingForGameServerConnection | you pressed play, or made a new character |
| 8 | WaitingForFullUpdate | waiting for everything about your character |
| 9 | WaitingToSendInPlay | loading the place |
| 10 | WaitingToReceiveInPlay | waiting until the server lets you in |
| 11 | WaitingForCinematic | a film plays before you can move |
| 12 | InPlay | you are in the world |
| 13 | LocalTeleport | moving to another spot without a new full update |
| 14 | DeepTeleport | moving to another place with a new full update |
| 15 | WaitingForLogout | leaving |

A step is only left in the right order. If a message comes in the wrong step, the client ignores it and writes a line to its log.

Each change is also written to a shared variable for the windows (`0x4278b0`). So the interface always knows which step it is. Shared variables are on the page about [the interface](INTERFACE.md).

The messages of steps 2 to 8 are on the page about the [login](../protocol/LOGIN_FLOW.md).

## Loading a place

The game calls a place a playfield. This is what happens after you press play:

1. **The place.** The server says which playfield it is, where in it you stand, and some rules for it, such as the PvP rules (`0x725570` and `0x725240`).
2. **The character.** The server sends everything about your character. Now the client goes to step 9 and starts a timer (`0x4288b0`).
3. **The check.** The client now looks again and again if it is ready (`0x427d10`). To save work, it looks only every fifth time through its main loop. It asks three questions:
   - Is there a playfield?
   - Are all its parts loaded? It goes through two lists of parts and asks each one (`0x71eab0`).
   - Is nothing else still being loaded (`0x9224b0`)?
4. **"I am ready."** If all three answers are yes, the client sends a short message to the server, named CharInPlay, and waits in step 10.
5. **"Come in."** The server answers. If a film has to be shown first, the client goes to step 11. Otherwise you are in the world (`0x428a40`).

**A file that does not load cannot block you for ever.** If one resource needs more than 120 seconds, the client writes that to its log and stops waiting for it (`0x9224b0`).

## If it takes too long

The timer has a limit. It is a setting with a name, so it can be changed without a new client. If the limit is 0, there is no timer.

When the time is up (`0x429170`):

- If your character is there, the client goes on anyway. It sends "I am ready", and you enter the place as it is. Interpretation: that is when you see a world with parts missing.
- If there is no character, the client gives up and logs you out.

The film in step 11 has a time limit of the same kind.

## Teleporting

When you are about to be moved, the server sends a message with two yes-or-no values (`0x52e7b0`). The client only accepts it while you are in the world (`0x429070`).

- **The first value** says which kind it is. With yes, it is a local teleport: your character is only put at a new spot (`0x5380e0`). With no, it is a deep teleport: the client waits for the full update of the character and then goes through step 9 again.
- **The second value** is kept until you arrive. It says if a film has to be shown first.

If a teleport fails, the server says so. Interpretation: the client then goes straight back to step 12 (`0x429110`).

## The map of portals

The game's data has a list of all portals: the place they are in, the spot, and the place they lead to (`0xf26070`). At the start the client makes a network out of it. Interpretation: this is how it can show you the way to a mission that is in another place.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects, in this order:**

1. the playfield, with your position;
2. the full update of the character;
3. nothing more until the client says "I am ready" (CharInPlay);
4. then CharInPlay from the server. **Without this answer the client stays in step 10.** If your test client hangs at the end of loading, look here first.

For a teleport, send the message with the two values first. For a deep teleport, send the playfield and the full update after it.

**What the server should check:**

- The server decides where a character is. The client never says which place it wants to appear in; it only asks to use something, such as a portal.
- "I am ready" counts only once, and only from a character that is really waiting.
- Until then nobody should be able to attack the character, and it should not be able to act. Otherwise people with slow computers are beaten before they see anything.
- The client may say that it is ready when not everything is loaded. So do not take the message as proof that the player can see the world.
- Wait for a limited time. If the message never comes, take the character out of the world again.

## Still open

- How long the time limits are. They are settings, and we did not look up the values.
- How the loading screen itself is chosen and shown.
- How the client loads the world around you while you walk.
- What exactly the parts in the two lists are.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md) and [`protocol/PASSBLOB.md`](../protocol/PASSBLOB.md).
