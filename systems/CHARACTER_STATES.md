# What a character is doing: states

How the client (`TheSecretWorldDX11.exe`) keeps track of what a character is doing, such as standing, fighting or lying dead, in our own words. The steps from the login to the world are on the page [Entering and loading the world](WORLD_LOADING.md).

How to read it: most functions here are **partly read**: we know what they decide and which numbers they use, not every line. A script compared the numbers in the program with the names in the game's data. **Interpretation** means our best explanation, which may be wrong.

## In short

- A character is always in exactly **one state**: idle, fighting, dead and so on.
- On top of that it can have any number of **substates** at the same time: stunned, rooted, jumping and so on.
- The states are not fixed in the program. They are a list in the game's data. Only a few have code of their own; most of them only choose an animation.

## Where the list is

Database type 1010501 holds seven lists, and one resource with all seven together. The server says which one a character uses (`bcc`). In our captures this was number 12488 for every character: players, monsters and people of the story. We have not seen the other six in use. It has 36 states and 22 substates. Each entry has a number, a name, groups of actions and, for substates, a priority.

An entry without any group is thrown away while loading (`0x54aaa0`). In list 12488 this hits 10 states and 7 substates. So sneaking, crouching, blocking, being drunk and dancing are named in the data, but **a character of this game cannot enter them**. Interpretation: they are leftovers from an earlier game with the same engine. The code for some of them is still there.

## The state

The number is an ordinary value of the character, number 20. When the value is set, the client changes the state (`0x994bb0`, `0x53e4e0`, `0x543ce0`): it leaves the old state, enters the new one, and picks a new base [animation](ANIMATION.md) and way of moving. If the list has no such state, the character stays in the old one.

These states have code of their own (`0xa1f720`); all others share the code for "normal":

| Number | State | What the client does |
|---|---|---|
| 4, 31 | fighting, fighting on a mount | on entering, it tells the interface that the fight begins, and at the end that it is over. Aiming ends by itself when nothing is being cast (interpretation of the last part) |
| 29 | dead ("limbo") | on entering, it stops the body and what the character was doing, ends all substates, sets health to 0 and opens the window for the dead. On leaving, it tells the interface and lets the body move again |
| 94 | shut down | it only stops the body. Interpretation: for machines that are switched off |

Other numbers that the code tests: 1 idle, 7 flying, 8 swimming, 9 sitting, 27 on a mount, 69 running back to its place ("evade"), 72 talking, 76, 102 and 103 sitting or lying on a thing.

**Two rules for computer-controlled characters** (`0x53e4e0`):

- A dead one stays dead. No other state is accepted.
- One that runs back can only become idle, get on a mount or die. So you cannot pull it back into the fight on its way.

These rules hold for characters with a certain mark. That the mark means "computer-controlled" is an interpretation; it fits, because the client makes no record of a [fight](COMBAT.md) for them.

**Who sets the state?** Usually the server, as with every other value. The client also does it by itself when an action begins or ends: an action can name a state to go to and substates to add or remove (`0x53e270`, `0x53e360`). Getting on and off a mount, standing up, talking and dying do it too.

## Substates

A new substate is put into a list, the one with the highest priority first (`0x544450`). The first one that has a fitting animation decides what you see.

| Priority | Substate | Number | What the client does |
|---|---|---|---|
| 10 | in a cutscene | 38 | stops the body |
| 9 | knocked back | 24 | nothing by itself |
| 8 | stunned | 18 | stops the body, except while knocked back |
| 7 | rooted | 30 | the same |
| 6 | feared | 20 | stops the body and takes the control away |
| 5 | slowed | 65 | nothing by itself |
| 2 | aiming | 63 | see "fighting" |
| 1 | thrown to the ground | 35 | nothing by itself |
| none | jumping | 104 | nothing by itself |
| none | no movement | 96 | stops the body, only for players |

That "takes the control away" is what the mark does is an interpretation.

**What you cannot do** (`0xa1fbf0`, `0xa1fe80`). Before an action starts, the client goes through the substates in their order:

| While you are | You cannot |
|---|---|
| stunned | move, use gestures, change gear, dodge, climb, handle objects and more |
| knocked back or on the ground | the same |
| feared | the same, and also not attack or use items |
| in a cutscene | move, attack, use items, dodge, handle objects and more |
| rooted | move and dodge. Everything else is allowed |

**One surprise:** attacks and items are *not* stopped by the client while you are stunned, knocked back or on the ground. The request goes on. Interpretation: some abilities may be used to break free, and the server knows which.

## Leaving the game

There are ten reasons for leaving, numbered 0 to 9 (`0x426a60`): none, back to the characters, back to the login, quit, log in again, thrown out, the client waited too long, the server is lost, the server waited too long, and the end of the program.

If you want to leave while you are in the world (`0x427220`):

1. In a fight the client refuses and shows a message (`0x5eab50`, partly read).
2. Otherwise it tells the server, and a window counts down **15 seconds**. The window itself counts, in its script.
3. You can cancel. Then the client tells the server that too (`0x5eacc0`).
4. When the time is up, or when you press the button to leave now, the client goes to step 15 and leaves.

**Alt+F4** does the same. If you press it a second time within **3 seconds**, the client leaves at once, even in a fight. That these are the keys is an interpretation, from the name of a text. Game masters do not have to wait (interpretation).

**What our captures show.** The request to leave is there 45 times. The player waited to the end 5 times, and each time the server ended the game itself, 15.1 seconds after the request (`OnQuitGame`). In 33 cases the client left earlier. It then sends the server nothing more about it: it simply goes back to the player server. The other 7 were cancelled or asked again, or the capture ends.

## For anyone who builds a client or a server

This part is our advice, not something we read in the client.

- Keep the list in data. New states then need no new code.
- The server must check everything again. The client lets attacks through while stunned, and a changed client lets everything through.
- After "leave now", the player is gone from the client, but the character should stay in the world until the 15 seconds are over. Otherwise leaving is a way out of danger.
- Do not send a state that has no groups in the list. The client ignores it.

## Still open

- What the two extra kinds of substate "charged" (84) and "charmed" (19) were for. The first is not in the list at all.
- State 68, which the code treats like 69, is not in the list either.
- How long the character stays in the world after "leave now". The one who leaves cannot see it; another player would have to watch.
