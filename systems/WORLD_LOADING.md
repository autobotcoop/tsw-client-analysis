# How you get into the world, and from one place to another

A plain-English description of logging in, loading a place and teleporting in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are read, unless it says otherwise.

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
| 15 | WaitingForLogout | leaving, see [Leaving the game](CHARACTER_STATES.md#leaving-the-game) |

A step is only left in the right order. If a message comes in the wrong step, the client ignores it and writes a line to its log.

Each change is also written to a shared variable for the windows (`0x4278b0`). So the interface always knows which step it is. Shared variables are on the page about [the interface](INTERFACE.md).

The messages of steps 2 to 8 are on the page about the [login](../protocol/LOGIN_FLOW.md).

## Loading a place

The game calls a place a playfield. This is what happens after you press play:

1. **The place.** The server says which playfield it is, where in it you stand, and some rules for it, such as the PvP rules (`0x725570` and `0x725240`).
2. **The character.** The server sends everything about your character. Now the client goes to step 9 and starts a timer (`0x4288b0`).
3. **The check.** The client now looks again and again if it is ready (`0x427d10`). To save work, it looks only every fifth time through its main loop. It asks four questions:
   - Is there a playfield?
   - Are all its parts loaded? It must have its map, and then the client goes through two lists of parts and asks each one (`0x71eab0`).
   - Is nothing else still being loaded (`0x9224b0`)?
   - Is your character there?
4. **"I am ready."** If all four answers are yes, the client sends a short message to the server, named CharInPlay, and waits in step 10.
5. **"Come in."** The server answers. If a film has to be shown first, the client goes to step 11. Otherwise you are in the world (`0x428a40`).

**A file that does not load cannot block you for ever.** If one resource needs more than 120 seconds, the client writes that to its log and stops waiting for it (`0x9224b0`).

## If it takes too long

The timer has a limit. It is a setting in the game's data, named `FlowControl_PlayfieldLoadingTimeout`, and it is counted in seconds. If the limit is 0, there is no timer (`0x4288b0`).

**In the copy of the game we looked at, this limit is 0.** So the client waits as long as it takes. The server can send other values for such settings (partly read), so the real server may have used a limit.

If there is a limit and the time is up (`0x429170`):

- If your character is there, the client goes on anyway. It sends "I am ready", and you enter the place as it is. Interpretation: that is when you see a world with parts missing.
- If there is no character, the client gives up and logs you out.

The film in step 11 has a time limit of the same kind, named `FlowControl_CinematicTimeout` (`0x428a40`). When it runs out, you are in the world (`0x4293f0`). We did not find this setting in the part of the game's data that we could search. A setting that is missing counts as 0 (`0x442e70`), and then there is no limit for the film either.

The server can change settings when you log in (`OverrideGameTweaks`). In our captures it sent the same list at every login. It is mostly about events, seasons, rewards and closed missions. Neither of the two time limits is in it.

## Teleporting

When you are about to be moved, the server sends a message with two yes-or-no values (`0x52e7b0`). The client only changes its step for it while you are in the world (`0x429070`).

- **The first value** says which kind it is. With yes, it is a local teleport. With no, it is a deep teleport: the client waits for the full update of the character and then goes through step 9 again.
- **The second value** is kept until you arrive. It says if a film has to be shown first. The client keeps it even when the message comes in the wrong step.

**A local teleport also ends with "Come in".** The client leaves step 13 when the server sends the same message as at the end of loading (`0x428a40`), or when the teleport fails.

The move itself is a separate step (`0x5380e0`). It looks at the kind of place you are sent to:

- For one kind, the character is put at the new spot and turned the right way. This is done for other characters too, not only for yours.
- For every other kind, and only if it is your own character, the client starts to close the place you are in (`0x515690`, partly read). Interpretation: this is the deep teleport.

If a teleport fails, the client goes straight back to step 12 (`0x429110`). The server says so with a message of its own, `TeleportFailedIIR_c`. The client does nothing with it except to pass the news on inside the program (`0x52e680`). It shows no reason to the player at this point.

There is a second message, `TeleportProblem`, which carries a reason as text (`0x453cc0`). We did not follow what the client does with it.

## The loading screen

**When you see it.** The client shows the loading screen in steps 8, 9, 10, 11, 13 and 14, and takes it away in every other step (`0xa7f700`). For a local teleport (step 13) there is a setting, `ShowLocalTeleSplash`. It is on in the game's data. If it is off, a local teleport shows no loading screen (`0xa81cd0`). A mark in the client can also leave it out once; we did not follow who sets it.

**Which picture you see** (`0xa8a170`):

1. The game's data has a store of loading pictures. The number of each picture also says which place it belongs to (`0xa8a020`). The client takes the pictures of the place you are going to and picks one of them by chance.
2. If the place has no picture, the client looks into the folder `loadscreens` of the interface files and picks any JPG file there by chance (`0xa8adc0`).

In our copy of the game the store holds 149 pictures for 126 places. 110 of these places have one picture, so they always look the same. The other 16 have two to four. The folder holds three general pictures.

The client can also choose a picture by language instead of by place, three times out of four. For that, a switch in the client must be on, and we do not know what turns it on. Our copy has no pictures by language, so with the switch on it would take one from the folder (interpretation).

The picture keeps its shape. If the window has another shape, the client cuts off a part of the picture.

**The tip.** The line of text is picked by chance from one group of texts, number 10017 (`0xa8ad20`, `0x55e550`; the second is partly read). The setting `ShowLoadingTips` turns the line off.

**The two bars.**

- **The large bar** shows how many files are still waiting, compared with the largest number so far (`0xa8b0a0`). It is updated every half second and only moves forward, in small steps. So it is not a clock: it says nothing about the time that is left.
- **The small bar** belongs to files that still have to be downloaded (`0xa8b210`). While there are any, a box with a text is shown too. After 60 seconds the text in the box changes (`0xa8b2d0`).

**Coming and going.** Two settings give the times, `SplashScreenFadeInTime` and `SplashScreenFadeOutTime`. In the game's data they are 2 and 5 seconds.

- At the start nothing fades, in spite of the name (`0xa81cd0`). The picture is there at full strength at once, and the client does nothing but draw it until the first time is over. So these two seconds are added to every loading. A rebuilt client could set the value to 0.
- At the end the screen fades out while the world is already running behind it (`0xa821e0`). The interface scripts can ask the client to skip the fade once.
- There is a second script command, `disableSplashScreenFade`. It sets a mark, but we found no code that looks at this mark. It seems to do nothing.

**In the log.** The client writes a line when the screen comes and one when it goes, with the seconds in between. In 20 visits of our own the time was 7 to 68 seconds, and 13 in the middle.

## How the world loads while you walk

The functions of this part are partly read. In short: the ground comes in pieces around the camera, and pictures get sharper as you come closer.

**The ground.** The ground of a place is cut into squares, and each square into four smaller ones, several times over (`GroundQuadTreeNode.cpp`). Large squares are rough, small ones are fine.

1. When the camera has moved 8 units or more, the client looks at the squares again (`0xc83770`).
2. Squares that are now too fine for their distance are thrown away (`0xc8a120`). The rough square above them stays, so there is no hole.
3. Finer squares that are missing are loaded, the nearest first (`0xc8a2f0`). In the normal case this is done as a job beside the drawing.

How far the fine ground reaches is the setting *ground distance* on the page [Ground, grass and water](GROUND_GRASS_WATER.md) (interpretation).

**The pictures.** Every picture knows which objects use it, and from which distance each of them needs a sharper version (`0xd20ac0`, `0xdc40d0`). The client compares this with the camera in every frame that it draws (`0xc14da0`, `0xd21180`):

- A picture starts with a small version and gets the sharp one when an object that uses it is near enough.
- There is a limit for all pictures together: 512 megabytes, or 768 if the computer allows it (`0x16b4ca0`).
- Over the limit, the client halves the area it wants for its pictures, again and again until they fit (`0xd21180`). When there is room again it waits some 600 rounds and then doubles it. So a crowded place looks a little less sharp for a while (interpretation).

**The models.** A model that is made of several files is shown only when all of them are there (`0xccfb50`, `0xccfdf0`). We did not find a rule that loads or drops models by distance. Interpretation: the models of a place are asked for when the place is loaded.

**Who reads the files.** The client uses half of the processor's cores as helpers for loading (`0x46bc10`). The main thread only hands out the finished files, about a hundred at a time (`0x920640`). Some code does wait for a file, and then the game stands still for that moment (`0x920db0`).

**Throwing away.** When you leave a place, the client empties its store of unused files (`0x515690`, `0x922fa0`).

## Files that are not there yet

An installed game does not have all the files that its list names. The list of files (`le.idx`) names every one, with its size and a checksum (MD5), and says where it lies on the computer or that it is not there. The client fetches a missing file when something asks for it.

1. It asks the update server for the file by its checksum, not by its number (`0x9247a0`). Two equal files are the same request.
2. It works out the checksum of what came, unpacked if it was packed, and compares it with the list (`0x924c80`, partly read).
3. It stores the file. From then on it is there.

**Our copy** has been used for playing, but 143,296 of 709,723 files are missing, 11.5 GB by the sizes in the list. For a missing file this is the packed size: it was for all 102 that we asked for. That is the same number as a month before.

| What | Missing | Of | Size |
|---|---:|---:|---:|
| meshes (1010001) | 23,716 | 66,941 | 2.8 GB |
| textures (1010004) | 10,781 | 35,398 | 2.1 GB |
| voices in other languages (1020003) | 22,404 | 34,419 | 1.8 GB |
| type 1066602, not read by us | 40,069 | 61,717 | 1.0 GB |
| pictures of type 1066603 | 21,459 | 37,468 | 0.2 GB |
| shapes to walk on and bump into (1000005 to 1000007) | 918 | 1,185 | 1.8 GB |
| type 1000013, not read by us | 758 | 759 | 0.8 GB |
| descriptions of places (1070003) | 459 | 660 | small |

**The missing files are of two kinds.** The list has a mark for each file (the lowest bit of its second byte).

- **The voices in other languages** have the mark. The launcher leaves them out on purpose: its log names the same number of files, with the same size, as left out because of the language.
- **The other 120,892** (9.7 GB) do not have it. The launcher does not count them as something to download. Of the 566,427 files that are here, all but 112 have the mark. Interpretation: the mark means "belongs to the normal delivery". The files without it come one by one, when the game needs them. On 2026-12-25 we asked the update server for 101 of them, 100 of these drawn at random from the files of at most 2 MB, and for one voice. It had all 102, and each had the right checksum. So the server very likely still has nearly all of them. Larger files were not in the sample.

**What the 120,892 files belong to.** We followed the numbers from items and places to the files.

- **Clothes and weapons.** 5,430 items name a missing mesh or texture, 3,390 of them clothes. For 26 of 86 named outfits not one piece is complete here. Of the 112 files without the mark that are here, 73 belong to an item. Interpretation: the game fetched them because someone near us wore them.
- **Newer items above all.** Of the items with the highest numbers more than half lack a file, of an early group fewer than 1 in 100.
- **Places.** Of 660 descriptions of places, 459 are missing. The tiles of types 1066602, 1066603 and 1066606 carry the number of their place, and 53,800 missing tiles belong to these 459. The first two such descriptions that we fetched are test places from the making of the game. We have not looked at the others yet.
- **Not used by anything we know.** 10,950 of the 23,716 missing meshes are named by no mesh index that is here. They may be leftovers (interpretation).

**Goods from the item shop.** The data do not say which clothes were sold there, so we cannot count them. The game has texts that say that some makeup and hair must be bought. The 50 looks packages with a lock are complete here. For 49 pets and mounts the texts do name the shop as the source, but no file ties them to a body: see [Item shop](ITEM_SHOP.md). Of all bodies with "mount" in their name 39 of 43 lack a file here, of those with "pet" 16 of 29, and of the others about one in seven. They are not all from the shop.

12 types are missing completely. Perhaps the client never asks for some of them (interpretation). For example, 1010515 is a second form of the effect packages, and the first form is there.

**Are the files we have whole?** We compared all 566,427 with the list. 546,309 of 546,386 files without a certain mark have the right checksum. The other 77 are textures; they have the form of a texture, but we do not know why their checksum differs. Of the 20,041 files with the mark, all but one are pictures, and 18,798 textures among them have another checksum. Interpretation: they came in a smaller form and were unpacked before they were stored, see [Textures](TEXTURES.md).

**For anyone who wants to keep the game alive:** whatever only the update server has is only as safe as that server. The checksum in the list proves that a copy found later is the right one, except for textures that were unpacked.

## The map of portals

The game's data has a list of all portals: the place they are in, the spot, and the place they lead to (`0xf26070`). The client makes a network out of it. A portal that leads to the place it stands in is left out. Interpretation: this is how it can show you the way to a mission that is in another place.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects, in this order:**

1. the playfield, with your position;
2. the full update of the character;
3. nothing more until the client says "I am ready" (CharInPlay);
4. then CharInPlay from the server. **Without this answer the client stays in step 10.** If your test client hangs at the end of loading, look here first.

For a teleport, send the message with the two values first. For a deep teleport, send the playfield and the full update after it. For a local teleport, do not forget to send CharInPlay at the end: without it the client stays in step 13.

Do not count on the client to give up by itself. With the settings in the game's data it has no time limit for loading.

**What the server should check:**

- The server decides where a character is. The client never says which place it wants to appear in; it only asks to use something, such as a portal.
- "I am ready" counts only once, and only from a character that is really waiting.
- Until then nobody should be able to attack the character, and it should not be able to act. Otherwise people with slow computers are beaten before they see anything.
- The client may say that it is ready when not everything is loaded. So do not take the message as proof that the player can see the world.
- Wait for a limited time. If the message never comes, take the character out of the world again.

## Still open

- What the client does with the reason in the message `TeleportProblem`.
- What turns on the choice of the loading picture by language.
- Whether models are loaded or dropped by distance while you walk.
- Which slider sets the first quality number for pictures (`0xcb37d0`).
- What exactly the parts in the two lists are.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md) and [`protocol/PASSBLOB.md`](../protocol/PASSBLOB.md).
