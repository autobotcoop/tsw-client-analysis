# How you choose a target

A plain-English description of how the client (`TheSecretWorldDX11.exe`) finds, keeps and drops your targets: with keys, with the mouse, with the crosshair, and on the ground. In our own words.

How to read it: everything here comes from reading the decompiled code, the default settings and the interface scripts. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong. We did not run the game for this page.

## In short

- You have two targets at the same time: an **offensive** one and a **defensive** one, normally an enemy and a friend.
- The client chooses the target by itself and then tells the server.
- The Tab key goes from near to far, first through what is in front of you.
- There is a crosshair mode in which you target what you look at. Its key (T) seems to do nothing in this version, but other parts of the client can switch the mode on.

## The two targets

One object in your character holds both (`0x9b72b0`). Its two setters are `0x616410` (offensive) and `0x9b7530` (defensive).

When a click or the interface names a target without saying which of the two it is, the client decides (`0x616880`):

| What was chosen | What happens |
|---|---|
| a character who is a friend and not an enemy | becomes the defensive target |
| any other character, or a thing | becomes the offensive target |
| nothing | clears the offensive target; if there was none, clears the defensive one |

So clicking into empty space twice clears first the one and then the other.

## The Tab keys

| Default key | What it does |
|---|---|
| Tab, Shift+Tab | next and previous enemy |
| Ctrl+Tab, Ctrl+Shift+Tab | next and previous friend |
| Alt | yourself as the defensive target |

The choice is made in `0x9b7840`, from a list built in `0x616dc0`:

1. **In front.** Everyone within 25 m and inside a cone of 45 degrees in total. The cone follows the camera or the character, depending on how you are moving.
2. **Close by.** Everyone else within 3 m, in every direction.
3. **Order.** By distance; the angle only decides between equal distances. Those from step 2 are counted as 10 m farther away than they are, so what is in front mostly comes first.
4. **Checks.** You must have a clear line of sight, and characters with a certain mark are left out. Interpretation: that mark means dead.
5. **Next or first.** Each press goes one further in the list. If the last press was more than 2 seconds ago, the client starts again with the nearest one that is not already your target.

The player can change all four numbers in the options: range 3 to 40 m, circle 0 to 40 m, cone 10 to 180 degrees, time 0 to 10 seconds.

The key for yourself remembers the friend you had and can put them back (`0x42e660`, partly read).

## The mouse

- The client sorts the things around you by distance and sends a line through the pointer. The first thing that is hit and passes a further check is the one under the mouse (`0x528af0`, partly read). It can also try more lines in a ring around the pointer.
- The left button turns the camera, the right button turns the character (`0xa68850`). These are two of the "action modes" below.
- A click into empty space clears a target (`EmptyClickClearsTarget`, on by default). A timer of half a second belongs to this (`0xa6d1a0`, `0xa6d3c0`). Interpretation: if you hold the button longer, you wanted to turn the camera, and your target stays.
- `SelfMouseTarget` (off by default) belongs to the code for the mouse (`0x528390`). Going by its name, it lets you click on yourself.
- `MouseOverTargeting` belongs to the team window alone. Its name is not in the program, only in the scripts of that window: pointing at a member can make them your target. The options call the three choices off, free and focused.

## What the mouse is doing: six modes

The client always is in one of six modes (`0xa452e0`):

| Number | Mode | When |
|---|---|---|
| 0 | default | the pointer is free |
| 1 | camera | left button held |
| 2 | character | right button held |
| 3 | turning a new character | while making a character |
| 4 | ground | choosing a place for an ability |
| 5 | targeting | crosshair in the middle |

## The crosshair mode

In mode 5 the client puts the pointer in the middle of the screen (`0xa69b50`). Then it keeps looking at what lies along the view (`0xa6a820`, `0xa6a1d0`):

- **An enemy** in the middle becomes the offensive target at once.
- **A friend** in the middle becomes the defensive target, unless you chose your defensive target yourself. A click or a key for a team member counts as choosing.
- A defensive target more than 50 m away is dropped.
- If you look away, the enemy stays your target for a moment. This uses timers and an angle (`0xa6b050`, `0xa6acc0`, partly read).

**The T key.** The key `Toggle_Target_Mode` leads to `0x430390`, which would switch this mode on and off. But first it tests a flag, and stops if the flag is zero. The flag is zero when the program starts, and its address stands nowhere else in the program file. Interpretation: the key was switched off for the released game.

Other ways into the mode exist: a function of the player's character that takes yes or no (`0x9ad450`), the end of a cutscene (`0x64a370`), and the closing of some windows (`0xa41e80`, `0xafa6b0`). The last ones bring the mode back if it was on before. We did not find who calls the first one.

## Aiming at the ground

Some abilities need a place and not a target (`0x53f460`). The client then goes to mode 4:

- It draws a mark on the ground under the pointer (`0xa6c170`, `0xa6c5b0`, `0xa6c940`, partly read). Its size and the allowed distance are handed over when the mode starts.
- The mark is made anew when the place goes out of range or comes back into it. Interpretation: it then looks different.
- Releasing the left button takes the place (`0xa6cb40`, partly read).

There is also a "simple ground target" key (Ctrl) and an option that reverses it. We did not read what they do.

## Using an ability without a target

`AutoTarget` is on by default and is not in the options menu. Two functions look at it (`0x53bc40`, `0x9fa270`), and both do the opposite of what the name suggests: they look for an enemy for you only when the setting is **off**.

The function that prepares an ability (`0x9d3f70`, partly read) has a search of its own that does not look at the setting. Interpretation: when the setting is on, this later step finds the target. That search prefers the smallest angle to where you look, not the smallest distance (`0x9b8370`, `0x9b7ed0`).

## What the server hears

After every change that you make, the client sends `LookAtIIR_t` with the target and a number: 2 for offensive, 1 for defensive (`0x63bdc0`). The server's message to look at something has the same name. The client does not wait for an answer.

## When a target is lost

The client listens to three events of the target (`0x615f90`, `0x6161d0`). When the target fades out, it is cleared. When its number `0x41a` changes, the client checks whether it still can be your enemy (`0x615cf0`); interpretation: the number says which side it is on. A third event clears it too, but we did not find who sends it. See [How one part of the client tells the others](EVENTS.md).

## What you see

Four parts are made for this at the start (`0xa37a30`): what is under the mouse, a glow around the target, a text beside it, and a mark on the ground under it. The mark is on by default, and the glow is off.

## Outlines

Some models get a coloured line around them. The client puts a mark on the model (`0x8f3530`), and marked models are drawn one by one in a step of their own (`0xd84c80`, partly read). Three things set the mark:

- the target, when it changes (`0xa66820` and `0xa66e40`, partly read);
- things that you can use, if the setting `HighlightInteractableItems` is on (`0xf76ec0`, partly read);
- a step in a script or an effect that switches the outline of one thing on or off (`0x7047c0` and `0x7048a0`).

For targets there are two settings, `PvPOutline` and `PvEOutline`, one for fights between players and one for the rest. Each can be: enemies and friends, only enemies, only friends, or none.

## For anyone who builds a server

This part is our advice, not something we read in the client.

- Accept `LookAtIIR_t` from the client and keep both targets for each player.
- Check range and line of sight again when an ability is used. The client's own check is no protection.

## What we do not know

- Who switches the crosshair mode on in normal play.
- What the simple ground target key does.
- What the third event is that clears a target.
- What exactly happens between looking away and losing the enemy in crosshair mode.
- How the mark on the ground is drawn, and if the "glow" of the list above is the same as the outline.
