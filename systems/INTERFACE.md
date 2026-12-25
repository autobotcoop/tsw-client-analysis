# How the windows on the screen work

A plain-English description of how the interface is connected to the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## Two worlds

The windows are small Flash films with scripts. The game itself is ordinary compiled code. Between them is a list of functions that the scripts may call, about a thousand of them. When you press a button, the script calls one of these functions, and the client does the rest. The whole list is in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).

That is also why add-ons made by players can work: they use the same list.

## Shared variables

The most useful idea here is the shared variable. It has a name, and any part of the game can read it, change it, or watch it. The client calls it a distributed value.

| What | Function |
|---|---|
| does it exist? | `0x9800f0`, read |
| get the value | `0x980780`, read |
| set the value | `0x980150`, read |
| get or set the standard value | `0x980500` and `0x9804a0`, read |
| remove it | `0x980090`, read |
| watch one variable | `0x9807e0`, read |
| watch all, or stop watching all | `0x980c40` and `0x980c70`, read |

**What happens when a value is set** (`0x980150`, read):

1. If nobody knows the name, nothing happens.
2. If the variable has a smallest or a largest value, the new value is brought into that range.
3. If the value did not change, the client stops here.
4. Otherwise it stores the value and tells everyone who watches it, first those who watch this variable and then those who watch all.

You can watch a variable that nobody has made yet. The client then makes it, without a value (`0x9807e0`).

A script can also use such an object without a name. Then it is just a box for one value (`0x980480`, read).

## Opening a window

Every window has a shared variable of its own. **To open a window, the client sets its variable to "true". To close it, it sets it to "false"** (`0xbaa410` and `0xbaa470`, read; `0x4c45c0`, read). Closing only does something when the window is open. The part that shows windows watches the variable and does the work.

This is simple and strong. A key, a button, a script, an add-on and the game itself all open a window in the same way, and none of them has to know the others.

- A window knows if it is active (`0xbaa480`, read) and the name of its variable (`0xbaa490`, read).
- A window can store its own settings, such as its place on the screen. They go into one more shared variable (`0xbaa4e0`, `0x4c4660` and `0x4c4700`, read).
- Only one window at a time can fill the whole screen. One call closes it (`0xbaa3f0`, read).

## Who gets a key

When you press a key, the interface is asked first (`0x437ed0`). The key goes to the part that has the keyboard at that moment, for example a text field (`0xafdec0`). If that part uses the key, the game never sees it. Only a key that nobody used is compared with the list of shortcuts (`0x435eb0`, partly read).

Even then a shortcut may do nothing:

- While the loading screen is up, all shortcuts are off (`0xa89230` and `0xa89cb0`, partly read).
- While you choose a new key in the settings, the next key goes there (`0x103d2e0`, partly read).
- While a window is open that blocks everything else, only shortcuts with the mark `ignore_modal` work. In the standard file these are ten: options, full screen, reload the interface, a window for developers, two kinds of screenshot, the bug report, and three for the chat.

Letting go of a key takes another way: the shortcuts hear of it even when a text field has the keyboard (`0x435e90`). Interpretation: so a key does not get stuck when you start to type while you hold it. The loading screen and a window that blocks everything still hold it back.

The Flash scripts look twice a second if a field has the focus, and tell the program when this changes.

## The ability bar

The bar is an object that the scripts reach in the same way:

- move something to another place; nothing is done if both places are the same (`0xba30f0`, read);
- take something off the bar (`0xba3070`, read);
- ask if an ability is on the bar (`0xba4960`, read);
- ask how many pocket slots there are (`0xba48c0`, read).

What happens when you press a place on the bar is on the page about [combat](COMBAT.md).

## Tooltips

The client builds the content of a tooltip, and the script only draws it. There is one function for each kind: ability, buff, passive ability, combination, item, and place on the bar. For items it can compare with what you wear.

## Writing to the log

Scripts can write to the client's log with five levels of importance: 0, 1 and 2 for information, 3 for a warning and 5 for an error (`0xb91120`, `0xb91100`, `0xb910e0`, `0xb910c0` and `0xb910a0`, read). This helps people who write add-ons.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

- The interface is on the player's side, and players may change it. So nothing that a window shows or hides protects anything.
- Most settings of the windows belong to the account or the character. A server that keeps them for the player saves them a lot of work.
- If a window stays empty, look first at which message fills it. The window itself seldom has a fault.

## Still open

- Which settings are kept on the server and which on the computer.
- How the list of windows is loaded at the start.
