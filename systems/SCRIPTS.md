# How the small scripts in the game data work

A plain-English description of the scripts that come with the game's data and run in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version, and a short one. These are not the scripts of the windows; those are on the page about [the interface](INTERFACE.md).

How to read it: **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. All functions on this page are partly read.

## Why there are scripts

Some rules are too special to be a number in a table: "this mission is only there when you know two others", for example. For such cases the designers wrote small scripts in the language Lua, version 5.1. They are part of the game's data, and each one has a number.

So the program holds the general rules, and the data holds the exceptions.

**Where they are.** All of them stand in one file of the resource database, type 1010223 with the number 0. After the usual twelve bytes it is one message in the form of [`LuaScriptList`](../protocol/proto/LuaScriptList.proto). It holds 11,439 scripts, nearly all as readable text:

| Kind | Scripts |
|---|---:|
| abilities (`MagicSpell`) | 7,644 |
| general, for client and server | 3,307 |
| conditions of missions | 396 |
| libraries | 75 |
| start and modules | 17 |

The form also knows kinds for the server alone. None of those is in the file.

## Where the client uses them

| Use | What the script does |
|---|---|
| missions | an extra condition for a mission to be available (`0x6a0ca0`) |
| conditions in general | says yes or no (`0x5e3290` and `0x796240`) |
| putting items together | decides about the result (`0x796620`) |
| effects | a condition for a part of an effect, or code that runs at a certain moment (`0x6cc550`) |
| start | some scripts run once when the client starts (`0x880720`) |

## The scripts of the abilities

7,644 of the scripts belong to abilities, passive ones and items that you use. 6,070 of the 29,361 abilities name a script (key 1298); the others do with the numbers in their data.

**When a script runs** is told by the names of the functions in it. The most frequent:

| Function | When (interpretation, from the name) | Scripts |
|---|---|---:|
| `OnUse` | the item or ability is used | 2,740 |
| `CreateTooltip` | the text of the ability is shown, with its numbers | 2,422 |
| `OnIHit` | I hit something | 1,070 |
| `OnBuffDeactivate` | an effect on me ends | 264 |
| `OnIWasHit` | I was hit | 231 |
| `OnSpellCast` | I use any ability | 193 |
| `OnILeaveCombat` | my fight is over | 184 |

**The numbered results.** Some names speak of levels of a hit. We compared them with the texts of the abilities that use them (**tested** on 1,025 abilities):

| Name | Meaning | Text says so |
|---|---|---:|
| `OnIReceivedL2HitSuccess` | an attack on me was a glancing hit | 47 of 52 |
| `OnTargetAchievedL1MitigationSuccess` | I penetrated the target | 68 of 74 |
| `OnIAchievedL3MitigationSuccess` | I blocked | 50 of 53 |
| `OnIEvaded` | I evaded | 39 of 39 |
| `OnICritOnAttack` | my attack was a critical hit | 53 of 55 |

**What a script can do.** It gives commands to a character. Most often it starts another ability (`castspell`), reads a value (`stat`), sets a [tag](LORE_AND_ACHIEVEMENTS.md) (`addtag`), makes an item (`spawnitem`), or looks for, counts and removes effects (`hasbuff`, `getbuffcounters`, `removebuff`). Of 10,311 uses, 10,125 are of commands whose names stand in the client, often with a short explanation of the command and its values. 598 scripts use chance, for example "in 16 of 100 cases".

**What is not in the scripts** is how much damage a hit does. They call `weaponhit` or `calculatedamage` and give a base value. The calculation itself is in the program, see [the damage formula](COMBAT.md#the-damage-formula).

Which of these scripts the client runs itself, and which only the server, is open. The client needs at least those for the texts.

## How a condition is checked

`0x796240`, partly read:

1. The client checks that the script with this number exists.
2. It gets the prepared form of the script. A script is prepared once and then kept, so the next time is quick.
3. It hands over the things that the script needs, such as the character.
4. It runs the script and takes the answer.

## The other language: scry

The message names also show a second kind of script, called "scry". Interpretation: scry scripts run longer stories, such as what happens around a mission, and they run mostly on the server.

The client has scripts of its own of this kind: 2,713 groups in the game's data (type 1010028). Interpretation: most are for sounds and effects, by what the files call themselves. A script is a list of steps, such as "play a sound", "wait some seconds" or "run an action". One kind of step runs Lua, so the two languages can work together.

What the client sees of them:

- The server can ask for a window with a question and some buttons. The client sends back which button you pressed, with the number of the script that is waiting.
- The server can send data for a special window.
- The server can start one of the client's script groups by its number (`StartScriptGroupOnClient`). About half of the cutscenes in our recordings [start this way](SOUND_CAMERA_CUTSCENES.md#who-starts-it). The number can also come inside a list of actions.
- The server can also send a piece of Lua as text, which the client gets in `ScryLuaIIR`. Our recordings have 1,812 of these. Most of them switch lights and particle effects.
- One kind starts only for your own character, and not for others (`0x702db0`).

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server knows the same scripts by the same numbers.
- When a script on the server asks a question, it waits for an answer with the same number.

**What the server should check:**

- Every condition again, with its own copy of the script. The answer of the client is only a hint for the windows.
- An answer belongs to a question that was really asked, and is one of the buttons. It counts only once.
- A script cannot run for ever.
- Messages that are meant only for developers or game masters are refused for everyone else. Better still, a server for players does not have them at all.

## Still open

- Which functions of the game the scripts can call.
- How the two script languages work together, beyond the step that runs Lua.
- The scripts themselves. They belong to the game's data and are not part of this project.

The messages between client and server are listed in [`protocol/RPC_CATALOG.md`](../protocol/RPC_CATALOG.md).
