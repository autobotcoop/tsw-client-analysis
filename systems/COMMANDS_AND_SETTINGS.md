# Chat commands and hidden settings

You can type commands into the chat of The Secret World, such as `/who`. The client knows many more than players can use. It also has hundreds of settings that the options menu does not show. This page lists them by group.

How to read it: the names come from the client (`TheSecretWorldDX11.exe`) and from the game's own files. The descriptions are in our own words. **Interpretation** means our best explanation, which may be wrong. We did not try the commands in the game.

## In short

- **The client has three sets of commands**: 128 of its own, 121 for game masters, and 122 in a newer system that also holds the everyday ones.
- **Nearly all of the first two sets are locked.** The client only accepts them from a character with game master rights.
- **There are 25 game master rights**, and most of the game master commands need the one called `Developer`.
- **The settings files hold 531 settings**, and the game's data holds another 889 values for the rules of the game.
- **The server must check every command itself.** A lock in the client can be removed.

## The client's own commands

128 commands are made one by one in the client (`0x599980`, not laid out yet). 122 of them carry the same condition: the character's game master level must not be 0. They are tools for the people who made the game:

| For | Examples |
|---|---|
| Light and weather | `/fog`, `/heightfog`, `/sundir`, `/suncolor`, `/ambient`, `/water` |
| Drawing | `/enablegrass`, `/setgrassdistance`, `/showmeshid`, `/showboundingbox`, `/reloadshaders` |
| Camera | `/camerapath`, `/togglecamerapath`, `/moveplayerwithcamera` |
| Sound | `/playmusic`, `/interactivemusic`, `/playsfx`, `/soundsystem` |
| Animation | `/baseanim`, `/additiveanim`, `/actionanim`, `/visem` |
| Texts | `/getldbtext`, `/setlanguage`, `/flushldb` |
| Trouble on purpose | `/hang`, `/desync` |

Six have no such condition: `/oastartbenchmark`, `/oaendbenchmark`, `/loot`, `/fhelp`, `/funcom` and `/bugreportbtn`. We did not work out what each of them does for a normal player.

## Commands for game masters

121 more commands stand in one list (`0x586730`, not laid out yet). Each has a number that says which right it needs, and the client turns that into a condition (`0x5cf070`, not laid out yet).

| Right | Commands | Examples |
|---|---:|---|
| `Developer` | 77 | `/lua`, `/npcsleep`, `/settime`, `/setfaction`, `/gametweaks`, `/crash` |
| `SetStats` | 11 | `/set`, `/cash`, `/level`, `/jumpheight`, `/token` |
| `TeleportDynels` | 9 | `/teleporttarget`, `/unsummon`, `/whereis`, `/softreset` |
| `GetStats` | 6 | `/get`, `/getskill`, `/distance` |
| `TeleportSelf` | 3 | `/tp`, `/teleport`, `/teleportself` |
| `NPCCommands` | 3 | `/kill`, `/npc`, `/respawn` |
| `PlayerDamage` | 2 | `/inflict`, `/falldamage` |
| `Broadcast` | 2 | `/broadcast`, `/servcast` |
| `ACGspawn` | 2 | `/spawn`, `/resurrect` |
| `Sitecast` | 1 | `/sitecast` |
| `ChangeName` | 1 | `/setname` |
| `ChangeNick` | 1 | `/setnick` |
| `CanKick` | 1 | `/kickban` |
| none | 2 | `/gm`, `/system` |

- **`/gm` has no lock in the client.** It gives a character its rights, and it can take a password. So the server must refuse it.
- **`/gametweaks`** is about the same kind of named values as the [holiday switches](HOLIDAY_SWITCHES.md), going by its name.
- **Two carry the names of people:** `/ruictest` and `/hugomtest` are test commands that two developers made for themselves.
- `/mentor`, `/pupil` and `/combo` look like left-overs of older ideas (interpretation).

### The rights

A character's rights are stored as one number, and each right is one bit of it:

| Bit | Right | Bit | Right |
|---|---|---|---|
| `0x1` | `Developer` | `0x2000` | `AssistSummon` |
| `0x2` | `PlayerResurrect` | `0x4000` | `ChangeName` |
| `0x4` | `TeleportSelf` | `0x8000` | `ChangeNick` |
| `0x8` | `TeleportDynels` | `0x10000` | `ShowGMTag` |
| `0x10` | `PlayerDamage` | `0x20000` | `EffectCommand` |
| `0x20` | `GetStats` | `0x80000` | `NPCCommands` |
| `0x40` | `SetStats` | `0x100000` | `CanCloak` |
| `0x80` | `InvisibleToMonsters` | `0x400000` | `CanKick` |
| `0x100` | `ImmuneToAOE` | `0x1000000` | `GMChat` |
| `0x200` | `GodMode` | `0x2000000` | `NoCriteriaCheck` |
| `0x400` | `Broadcast` | `0x4000000` | `CityCheck` |
| `0x800` | `Sitecast` | `0x10000000` | `HideFromCommunityServer` |
| `0x1000` | `ACGspawn` | | |

## The newer system

A third set has its names and help texts in the game's text files, so they can be translated. We found 180 entries: 122 whole commands, and 58 that are parts of a command. This is where the everyday commands are:

| For | Commands |
|---|---|
| Talking | `/say`, `/shout`, `/tell`, `/reply`, `/me`, `/act`, `/group`, `/raid`, `/cabalsay`, `/chsay` |
| People | `/who`, `/friend`, `/ignore`, `/meetup`, `/invite`, `/invitetoraid`, `/follow`, `/target`, `/selectself` |
| Your character | `/afk`, `/emote`, `/sit`, `/stand`, `/stuck`, `/reset`, `/played`, `/born`, `/roll` |
| Chat channels | `/chat` with `join`, `leave`, `list`, `topic`, `kick`, `ban`, `mute` and more |
| Cabal | `/cabal` with `create`, `invite`, `promote`, `demote`, `tax` and more |
| The game itself | `/camp`, `/quit`, `/help`, `/alias`, `/option`, `/setoption`, `/reloadui`, `/reloadhotkeys`, `/logcombat`, `/petition` |
| Builds | `/gearmanager` with `save`, `use`, `list`, `createlink` and more |

- **`/born` tells you the day your character was made.**
- **Game master tools are in this set too**, such as `/cloak`, `/summon`, `/knockaway`, `/spawnitem` and `/quest`. We did not find out where the client or the server refuses them.
- **`/luke` lets a game master walk on air.** In the code the command is called "Skywalking".

### How a text finds its name

In the code, a command has a key such as `TellCommand_Name`. The number of the text is the PJW hash of that key, 28 bits long, in text group 10002. We checked this on all 180 keys: each gave a text, and the words of the 122 whole commands fit. This may help with other texts of the game.

## Settings on your computer

The default interface has three files of settings in `Data\Gui\Default`. The middle column goes by the names of the files and the settings:

| File | For | Settings |
|---|---|---:|
| `MainPrefs.xml` | the computer: picture, sound, language | 123 |
| `LoginPrefs.xml` | the account: chat, messages, camera | 70 |
| `CharPrefs.xml` | the character: windows, name tags, combat | 338 |

Some that the options menu does not show as such (by name, we did not try them): `CanSkipStartupVideos`, `HudFadeDelay`, `ChatBubbleGUI_Alpha`, `PreferredCamPos`, `SprintFoVChange`.

**Old names live on here.** Windows named `nano_window`, `ncu_window`, `perk_window` and `planetmap_window` are in the list. Nanos, the NCU and perks belong to Anarchy Online, an older Funcom game. **Interpretation:** the file began there and was never cleaned up. See also [Age of Conan leftovers](CONAN_LEFTOVERS.md).

## Values for the rules of the game

One file in the game's data (type 1000516) holds 889 named values. The server can replace them at login, and it does so for some, see [Holiday switches](HOLIDAY_SWITCHES.md).

| Begins with | Values | What it is about |
|---|---:|---|
| `Disable` | 132 | closes a mission or a message |
| `TWK` | 128 | fine tuning of movement, animation and more |
| `Login` | 122 | lights and camera of the login screen |
| `PvP` | 78 | rewards and times of player fights |
| `Hide` | 32 | hides a mount or a pet |
| `Camera` | 31 | zoom and camera paths |
| `Mitigation` | 25 | how much damage is taken off |

A few single values:

- **Fast travel** costs from 150 (Kingsmouth) to 700 (Kaidan).
- **Sprinting** has three speeds: 6, 6.5 and 7.
- **The backpack** starts with 50 places and ends at 250, the bank ends at 300.
- **Monsters** have a largest chase radius of 60 (`AIDefaults_MaximumChaseRadius`).

These are the values of one installed copy of the game.

## For anyone who builds a server

This part is our advice, not something we read in the client.

- Check the rights for every command on the server, by the character's own number. Never trust a command because the client sent it.
- Refuse `/gm` for everyone, or handle it outside the game.
- The list of rights above is a good start for your own roles, such as a helper who may teleport but not change stats.

## Still open

- What the six commands without a lock do for a normal player.
- Where the game master tools of the newer system are refused.
- Which settings of the three files the client still reads.

See also: [Events and named values](EVENTS.md), [Scripts](SCRIPTS.md), [Server guide](SERVER_GUIDE.md).
