# How crafting works

A plain-English description of crafting in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version: the crafting window, putting things together, taking them apart, what the server answers, and leftovers of an older system.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## The short version

The client knows no crafting rules. It shows a window, lets you place items, and tells the server what button you pressed. The server decides what can be made and sends back an answer.

## The window

The crafting window is an inventory of its own. It has three parts:

| Part | What it is for |
|---|---|
| the grid, 20 places | the materials, where their position matters |
| the item slot | the thing to take apart, or a preview of what you will make |
| the tool slot | the toolkit; the window only ever moves one into it |

The item slot comes right after the last grid slot, and the tool slot right after that.

An item you drag into the window really moves into that inventory. So the server always knows what lies in the grid, and the start message does not have to say it.

## The messages to the server

| Message | When | Function |
|---|---|---|
| start crafting | you press the button to put things together; the client also starts a crafting effect | `0xf9ed70`, read |
| start taking apart | you press the same button with an item in the item slot | `0xf9ee90`, read |
| end crafting | the crafting window is done | `0xf9ede0`, read |

None of the three holds any details. There is a fourth message that asks the server for its answer again; we have not found who sends it.

Closing the window itself is only a matter for the client: it finds the window by name and closes it (`0xf9ee30`, read).

## What the server answers

The answer holds a result, a number of items, a text, and the items themselves. The window reacts to the result. The names in the client show that the server checks in steps:

| Step | What is checked | What the window shows |
|---|---|---|
| 0 | is there any recipe at all | not ready |
| 1 | do any recipes fit these materials | not ready |
| 2 | are the right numbers of slots filled | not ready |
| 3 | are the materials in the right places | not ready |
| 4 | are there enough of each | a tool is needed |
| 5 | is the tool right | the text from the server |

After that a small script on the server has the last word. If it agrees, the window shows a preview of the result in the item slot, and you can press the button.

Taking apart works the same way in reverse: the preview shows the parts you will get in the grid. A preview item cannot be dragged.

Interpretation: after step 4 the window asks for a tool. So that result probably means that everything up to the amounts was fine.

## Leftovers of an older system

The client also has code for a list of known recipes: adding one, removing one, removing a group, looking one up, and a message window about forgetting a craft (`0x9ac0f0`, `0x9ab8b0`, `0x9ab8f0` and `0x9ac000`, partly read). It uses the word "tradeskill" instead of "crafting".

Interpretation: this belongs to an earlier design, in which characters learned recipes. The crafting window does not use it.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The server does all the work. It needs the recipes, the order of checks from the table above, and the preview item.
- The start message holds no details, so the server must use its own copy of the crafting window.

**What the server should check:**

- What lies in the window at the moment the button is pressed, and not what lay there for the last preview.
- Using up the materials and giving the result is one step.
- The preview item is not a real item: it cannot be moved, sold or kept.
- There is room for everything, before anything is used up. That matters most when taking apart.
- When the window closes or the connection is lost, the materials go back to the player.

## Still open

- The recipes themselves. They are not in the part of the client we read.
- Who asks the server to repeat its answer.
- Whether anything still uses the old recipe list.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
