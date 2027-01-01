# How cutscenes, the camera and sound work

A plain-English description of cutscenes, the camera and sound in the client (`TheSecretWorldDX11.exe`), in our own words.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are read, unless it says otherwise.

## Cutscenes are played by the game itself

A cutscene is not a film file. It is an **effect package**: a list of things with a time for each, such as a camera movement, a sound, or a character that appears. The same system makes the flashes and sounds of abilities. A cutscene is just a big one.

One entry on that list says "a cutscene starts here", and the same entry ends it (`0x6cf7b0` and `0x6cf880`). It also decides if you see the black bars at the top and the bottom.

### Who starts it

**The server does, in every case we could trace.** Our recordings hold 193 ends of a cutscene. For 178 of them we found the message from the server that came first (**tested**):

| Message from the server | Cutscenes |
|---|---:|
| start a group of scripts, by its number (`ScryScriptIIR_c`, of the type `StartScriptGroupOnClient` or `StartScriptGroupOnClientWait`) | 98 |
| a list of actions for a character, with the number of the package in it (`GameActionListIIR_t`) | 53 |
| the same list, with the number of a group of scripts in it | 23 |
| a message that starts an effect package (`EffectPackageIIR`) | 3 |
| a piece of Lua as text (`ScryLuaIIR`) | 1 |

The groups of scripts are in the game's data (type 1010028). They are written in the game's own script language, see [scripts](SCRIPTS.md#the-other-language-scry). 453 of the 2,713 groups hold the number of a package with a cutscene, and 438 of these use the command `rungameaction`. So the server sends only a number, and the client has the rest.

The times fit too. Each package says how long its cutscene is. 120 of the 178 ended within 3 seconds of the right time after the message. When we mixed up the lengths, it was 10. Of the others, 54 ended too early and 4 too late.

The early ones were skipped. When the player presses Escape, the client tells the server the number of the package (`SendCloudLogEvent`). That was so for 53 of the 54. It is also a second check: in all 60 cutscenes that were skipped, the number belongs to the message we had found. With the messages of other cutscenes it fits only 4 times.

For the other 15 we did not find the start.

### Loading comes first

Everything a package needs can be loaded before it starts: its resources, and the characters that play a part (`0x693c00` and `0x693f60`). While the client waits, the package stands still.

It does not wait forever. There is a time limit, and after it **the package starts anyway**, with whatever is there. The limit is a setting, `EffectPackage_PreloadTimeout` (`0x690ed0`). We did not find it in the settings file of our copy of the game. The client takes a missing setting as 0, so it probably hardly waits at all.

The client writes down what was missing only on the developers' own servers. On a normal server it says nothing.

### When it starts

`0x648800`:

1. If another cutscene is still running, the client ends that one first.
2. It starts an action with the number 145 on your character. If that does not work, your character gets a special state instead, number 38.
3. It remembers which package is playing, and marks that a cutscene is active.
4. It prepares your character (`0x649550`). Other effects that run on it are switched off. The others who play a part are prepared in the same way, when they appear.
5. The sound changes to a mix for cutscenes.

### Pressing Escape

`0x648c90` and `0x648ef0`:

1. The client sends the server a line for its statistics: which package it was, and after how many seconds you pressed Escape (`SendCloudLogEvent`, event 20).
2. If action 145 is running on your character, nothing more happens, and the cutscene goes on.
3. Otherwise the client stops the package and forgets it.

### When it ends

`0x649040`: the sound goes back to the normal mix, and every character that had a part is set back to normal. If your own character is there, **the client tells the server** that the cutscene is over (`ExitCinematic`, without any content). If no cutscene is running, the client does none of this.

After that, the entry that ended the cutscene switches to the normal camera (`0x6cf880`).

### What waits while a cutscene runs

- **Replacing a mission.** When the server asks if you want to replace a mission, the client does not show the question. It answers **no** for you (`0x9afd00`).
- **A line that a script lets someone say.** It is left out, and the script goes on (`0x82c640`). Without a cutscene, the client asks the server for the text and waits up to 60 seconds for it. If there is no voice for the line, it waits 7 seconds before it goes on.

## The camera

There is not one camera but eight, and only one of them is in use at a time. A number says which (`0x4c7ba0`):

| Number | Camera |
| --- | --- |
| 0 | the normal one that follows you |
| 1 | for cutscenes, moves along a path |
| 2 | for when you are dead |
| 3 | for talking to someone |
| 4 | follows something |
| 5 | for choosing a character |
| 6 | for making a character |
| 7 | stands still |

When the camera changes, the old one is told that it stops and the new one that it starts (`0x4c7de0` and `0x4c7ea0`). Before that, the client asks the new camera if it can be used now. If not, the old one stays.

**The normal camera** has a distance that you can change. When it draws your own character, it uses that distance to decide how clearly you see yourself (`0x4cd5e0`), with a highest value and sometimes a lowest one. Interpretation: your character fades when the camera comes too close, so that you can still see something.

**The camera for the dead** changes sides. Each time it starts, it turns the other way round than the last time (`0x4d29b0`). The client switches to it when your character dies, and back to the normal one when it lives again (`0x53ac80`, partly read).

**Paths.** A camera path has a name and belongs to a playfield. The windows can start one too, and say if the old camera should come back at the end (`0xba88b0`). If the name is not known, nothing moves; the client can write that to its log (`0x4d8090`). If the path is known, the client limits the start, the end and the speeds to what fits the length of the path.

Shaking and rolling are extras that are added to the camera in use. Abilities and scripts can ask for them.

## Sound

The client uses a bought sound library, FMOD Ex. The version is in [`LIBRARY_VERSIONS.md`](../LIBRARY_VERSIONS.md). The game's own code decides what is played and how loud.

### The sound files

Nearly all sounds are ordinary Ogg Vorbis files. We counted those of our own copy of the game:

| Type | What it is (interpretation) | Files | Hours | Size |
| --- | --- | --- | --- | --- |
| 1020002 | effects, nearly all mono | 19,766 | 31 | 1.02 GB |
| 1020003 | voices, with lip data in front | 12,015 | 29 | 0.95 GB |
| 1020005 | music and long sounds, most in stereo | 1,052 | 24 | 1.27 GB |
| 1020006 | files for FMOD itself: 33 WAVE files and 5 FMOD event files | 38 | not measured | 15 MB |

- **The voices are in three languages.** The voices on our disk are nearly all English. The game's list has 22,404 more that our copy does not have, with 57 hours: 11,225 are French and 11,179 are German. The names of the files say so (see below).
- **Effects are short.** Half of them last less than two seconds. But nine of them last between 24 and 59 minutes. They are old radio plays, see below.
- **Three sounds have six channels**, for surround sound.
- The voices carry the movement of the mouth. How that is stored is on the page about [animation](ANIMATION.md).

### The files still have their names

The game finds its files by number. But the data also holds the names that the makers gave them, in files of type 1020004: tables for 17 types of files, sounds included. Each table is a tree. Names that begin alike share their beginning, so a row often holds only the end of a name.

The end is enough to see the language of a voice: the names end in `_en`, `_fr` or `_de`.

**The old radio plays.** Nine sounds stand in a folder for old radio, among the files for radios. They belong to the Samhain mission The Broadcast, see [which radio plays what](#which-radio-plays-which-old-play). We read their names and did not compare the recordings with others.

| Number | Name in the files | Minutes |
| --- | --- | --- |
| 8763687 | Death Robbery | 30 |
| 8763688 | Ghost Hunt | 30 |
| 8763689 | Northern Lights | 29 |
| 8763690 | The Hitchhiker | 26 |
| 8763691 | The House in the Cypress Canyon | 30 |
| 8763692 | The Shadow People | 24 |
| 8763693 | The Thing on the Fourble Board | 25 |
| 8763694 | Three Skeleton Key | 29 |
| 8763695 | War of the Worlds | 59 |

The titles are those of American radio plays from the time before television was common.

#### Which radio plays which old play

In The Broadcast you look for radios "in places related to death". Each radio tells you a frequency, and each play has a frequency of its own. The numbers pair them:

| Zone | Where the radio stands | kHz | Play |
| --- | --- | ---: | --- |
| Kingsmouth | graveyard of the Congregational Church (240, 485) | 6236 | Death Robbery |
| Savage Coast | Black House, first floor (445, 765) | 6587 | Ghost Hunt |
| Blue Mountain | open grave in the Wabanaki graveyard (210, 740) | 7307 | Northern Lights |
| Scorched Desert | crashed plane (645, 1045) | 4623 | The Hitchhiker |
| City of the Sun God | doorway of the Black Pyramid (750, 450) | 5603 | The House in the Cypress Canyon |
| Besieged Farmlands | cemetery of St. Haralambie Church (850, 1270) | 4308 | The Shadow People |
| Shadowy Forest | graveyard of the Chapel of the Prince (845, 605) | 5706 | The Thing on the Fourble Board |
| Carpathian Fangs | Roman Baths (640, 355) | 8203 | Three Skeleton Key |
| Kaidan | grave under a cherry tree (835, 615) | 9057 | War of the Worlds |

- **The frequencies and the plays** come from the game's files. For each play we also found the recording that its power starts.
- **The places** come from a guide by players, [The Broadcast on TSWDB](https://tswdb.com/missions/seasonal/the-broadcast). It lists the same nine frequencies, but it is for the relaunch, Secret World Legends. [The older guide](https://legacy.tswdb.com/?p=15294) for the original game names the same places, and its coordinates differ by 5 at most. The game's map files do not hold these radios, so the server must place them.
- **You have to be close.** The one recording we looked at in detail, The Shadow People, is set to be heard within 16 meters.
- **Players can carry the plays with them.** The power "Paranormal Shortwave" opens a menu with all nine.
- **Interpretation:** we have no recording of a radio at work, so the link between a radio and its play rests on the numbers. In the original game the holiday events no longer run, see [Holiday switches](HOLIDAY_SWITCHES.md), so these radios have probably been silent since.

**What the radios play.** 212 sounds stand in the folder for radios, sorted by style or place. The names say what the makers meant them for; we did not listen to them.

| Folder | Files |
| --- | --- |
| Music for one place, such as Romania, New England, Fusang or the New York labyrinth | 51 |
| Electronica | 40 |
| Metal | 29 |
| Korean | 12 |
| Techno | 12 |
| Old radio: the nine plays, and one short clip | 10 |
| Rock, opera | 6 each |
| Rockabilly, reggae | 5 each |

The rest are smaller folders, among them classical, country rock, Arabic, lounge and the noise of tuning a radio.

**Combat music comes in small pieces.** More than half of all music files belong to combat. Many names speak of two bars of music and of low, medium or high. So the music of a fight is probably put together from short pieces, by how fierce the fight is (interpretation).

**A folder that should not be there.** One folder of music is named `test_do_not_ship_with_this`. It holds 18 files, and they came with the game anyway. Twelve of them test low, medium and high pieces; the others are samples such as piano, jazz and rock.

How sure this is: the tables do not say directly which branch a row belongs to. We worked it out in two ways, and they put 1,036 of 1,054 music files in the same folder. The numbers above are the same in both.

### Walls make sounds quieter

This is the nicest part we found (`0x82f030`). For a sound in the world, the client draws a straight line from you to the sound and looks at everything in between.

- Each thing on the line is made of a material, and a table says how much that material holds back.
- There are two numbers for each material. Interpretation: one for the direct sound and one for the echo.
- Several walls add up, but never to more than everything. Each wall takes its part of what the walls before it let through.
- If a sound is a tenth of a unit away or closer, nothing is held back.
- If there is no playfield yet, every sound is made much quieter: 80 percent is held back.
- If the playfield has no walls and floors to check against, everything is held back. The programmers did not expect this to happen; they left a note that asks if it can.

### Volume

There are settings for everything together, for sounds and for music, each with a switch. The interface has more sliders, for example for music in combat. They are all shared variables; see the page about [the interface](INTERFACE.md).

At the start the client sets these three switches to "on" and the main volume to 1 (`0x821ad0`). Interpretation: 1 is full, and your own settings are read afterwards.

### Kinds of sound

Every sound belongs to one of 30 kinds, which scripts can use by name (`0xa2ca70`). Five of them are music: for the menu, for loading, for the surroundings, for combat and for cutscenes. Others are voices, footsteps, the radio, firearms, and the powers of bosses. There are also five groups for the volume: voice, music, effects, interface and loading.

Scripts can start a piece of music, stop it, or change a value of it, so that the music fits what happens.

### Which music plays when

The program has no rule such as "in a fight, play this". A piece of music starts in only three ways (`0x9568d0`): a step in one of the game's scripts (`0x82e490`), the same command in the script language (`0x7fe670`), or a chat command (`0x5c2710`). So the scripts in the game's data decide. The kinds of music only separate the volumes.

Two pieces are different, because no script can start them so early: the music of the start and the music of the loading screen. Both are named in the sound settings in the data (type 1000623, `0x962440`, partly read). The client could choose the loading music by place or region, but our copy of the data names one piece for all.

## What the server has to do with it

The server [starts the cutscene](#who-starts-it). The pictures, the camera and the sound are all the client's work. These are the messages from the client:

- `ExitCinematic`: a cutscene is over. The client sends it once for each cutscene that ends, also when a new cutscene pushes the old one out.
- `SendCloudLogEvent`, event 20: the player pressed Escape. It holds the number of the effect package. This is only for statistics.
- `CinematicTransition`, with a yes or no for "starts". Our captures have it 215 times: 86 with yes and 129 with no. We did not find the code that sends it.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server starts a cutscene by the number of a script group or of the effect package, and the client has the rest. See [who starts it](#who-starts-it).
- After a teleport, the server may say that a cutscene comes first. This is on the page about [loading the world](WORLD_LOADING.md).
- The client sends `CinematicTransition` with "starts", but we did not check if it comes for every cutscene. The server should remember itself that one has started.

**What the server should check:**

- **A player in a cutscene cannot defend themselves.** Protect the character while it runs, but with a time limit. `ExitCinematic` comes from the client, and it may never come. It also does not say which cutscene it means.
- Do not take the Escape event as the end of the cutscene. It is sent even when the cutscene goes on.
- **A "no" to replacing a mission may not come from the player.** Do not ask during a cutscene, or ask again afterwards.
- If something happens at the end of a cutscene, such as a step of a mission, do not give it twice when a player skips the cutscene or plays it again.
- Never let important rules depend on the client having seen everything. Players may skip, and parts may be missing because they did not load in time.

## Still open

- What starts the 15 cutscenes for which we found no message from the server.
- What exactly action 145 is, and when it stops. State 38 is the substate for cutscenes, see [states](CHARACTER_STATES.md).
- A setting lets a cutscene change who is visible. It is on in our copy of the game, but we did not work out who is hidden.
- Which scripts start which music.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md).
