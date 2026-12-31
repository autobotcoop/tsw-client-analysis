# How crafting works

A plain-English description of crafting in the client (`TheSecretWorldDX11.exe` and its interface), in our own words. It is a first version: the crafting window, putting things together, taking them apart, what the server answers, what can be made, and leftovers of an older system.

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

## What can be made

The client does not hold the recipes, so this part has other sources. **Guide** means player guides from 2012 to 2016 say so (the list is below). **Item texts** means it stands in the game's own item data, which we checked. We have not crafted these things ourselves.

### Materials

| Material | Used for |
|---|---|
| Metal | weapons, barrier potions |
| Fire | talismans with attack rating, leech potions |
| Dust | talismans with heal rating, healing potions |
| Water | talismans with health, potions that heal over time |
| Runes | glyphs, animas, stimulants, kickbacks |

Each material comes in five qualities. Five of one make one of the next, and taking that one apart gives only four back (guide). The toolkit decides which quality you need and how good the result is:

| Quality level | Needed to make it | You get when you take it apart |
|---|---|---|
| 1 to 3 | imperfect | base |
| 4 to 6 | normal | imperfect |
| 7 to 9 | sacred | normal |
| 10 | pure | sacred |

The middle column fits the item texts: all 80 toolkits that name a quality and have a level from 1 to 10 agree with it. The last column is from the guides.

### Shapes

The grid is five places wide and four high. `X` is one piece of material. Only the shape matters, not where in the grid it lies (guide). Every recipe also needs a toolkit of its kind.

**Weapons**, 7 metal:

```
Assault rifle   Pistols     Shotgun     Blade       Hammer      Fist weapons
X X X X X       X X X X     . X X X X   . X . . .   . . . . X   . X X X
X . X . .       X X . .     X X X . .   X X X X X   X X X X X   X . . .
                X . . .                 . X . . .   . . . . X   . X X X

Blood magic     Chaos       Elementalism
X . X           . X X       . X .
X X X           X X X       X X X
X . X           X X .       . X .
                            X . X
```

**Talismans**, 12 pieces for the head, 10 for neck and waist, 8 for the others, all fire, all dust or all water:

```
Head        Neck        Waist       Finger      Wrist       Luck        Occult
. X X .     X X X X X   X X X X X   . X X .     . . X X     X X . .     . . X .
X X X X     . . X . .   X X X X X   X . . X     . X . X     X X . .     . X X X
X X X X     . X X X .               X . . X     X . X .     . . X X     X X X .
. X X .     . . X . .               . X X .     X X . .     . . X X     . X . .
```

**Glyphs and things to use:**

```
Glyph       Potion, anima   Pure anima   Stimulant     Stimulant   Kickback
4 runes     8 pieces        7 pieces     7 materials   8 runes     4 T, 5 E
. X .       . X .           . X .        X X X         X X X       T T T
X . X       X . X           X X X        X X X         X . X       E T E
. X .       X . X           X X X        . X .         X . X       E E E
            X X X                                      . X .
```

- **Potions and animas** come three at a time, a pure anima one at a time. A potion is made from metal, fire, dust or water, an anima from runes, and a pure anima from pure fire, dust or water with a toolkit of level 10. An anima raises one rating for an hour and ends when you die; a pure anima stays (guide).
- **Stimulants and kickbacks** are gadgets. They are not used up, and they have a waiting time of two minutes (guide).
- **A kickback** has a trigger rune (T) and an effect rune (E). The runes for critical power, physical protection and magical protection do not work as a trigger (guide).
- One guide says that a stimulant of metal looked right in the window but could not be made.

### Glyphs

Each rune stands for one rating (item texts):

| Offensive | Rating | Defensive | Rating |
|---|---|---|---|
| Denkyem | critical power | Earth | block |
| Lu | critical | Koru | physical protection |
| Trinity | penetration | Pentagram | magical protection |
| Wheel | hit | Wedjat | defense |
| | | Yggdrasil | evade |

Four equal runes give one rating. Two and two give two moderate ones. Three and one give a major and a minor one. Offensive and defensive runes cannot be mixed (guide).

The name tells the ratings. We compared the 25 names that a guide lists with the values in the item tables, and all 5,718 glyphs with these names fit:

| | alone | + critical | + penetration | + hit |
|---|---|---|---|---|
| **critical power** | Ferocious | Focused | Savage | Devastating |
| **critical** | Brutal | | Fierce | Ruthless |
| **penetration** | Piercing | | | Ravaging |
| **hit** | Accurate | | | |

| | alone | + physical | + magical | + defense | + evade |
|---|---|---|---|---|---|
| **block** | Solid | Vigorous | Pure | Valorous | Ardent |
| **physical protection** | Steadfast | | Attuned | Rugged | Fearless |
| **magical protection** | Warding | | | Enchanted | Elusive |
| **defense** | Stalwart | | | | Resilient |
| **evade** | Fleeting | | | | |

The files also hold glyphs for all 20 pairs of an offensive and a defensive rating, such as Hexed (critical power and magical protection). By the guides nobody can craft these, so they probably came only on finished items (interpretation).

A glyph is put on an item by placing both in the window, without a toolkit. It replaces the old glyph, and a glyph is lost when its item is taken apart (guide). What a loose glyph looks like in the files is on the page about [equipment](../equipment/README.md).

### Signets

Ten equal signets make one of the next power (item texts: 186 signets say so, always with the number ten). By a guide, signets cannot be made from materials, and putting one on an item needs a toolkit of its own.

### Where this comes from

- The shapes of seven weapons, all seven talismans, the glyph and the anima: read by us from pictures of the game's window on [Almar's Guides](https://almarsguides.com/computer/games/thesecretworld/crafting/recipes.php). They agree with the next source.
- All other shapes, potions, animas and gadgets: [Craft Patterns by Yokai and Sarcan](https://yokaiblog.wikidot.com/guides:craft-patterns). Blade and fist weapons are the same in a [player's chart from the beta](http://tswcrafting.blogspot.com/). For pure animas, stimulants and kickbacks it is the only source of the shape.
- Materials, glyphs, signets: the same guides, [TSW Database](https://legacy.tswdb.com/?p=14085), [Engadget](https://www.engadget.com/2012-08-23-chaos-theory-understanding-the-secret-worlds-crafting-part-on.html) and [Ten Ton Hammer](https://www.tentonhammer.com/tsw/guides/crafting).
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

- The recipes as the server has them. They are not in the part of the client we read; [what can be made](#what-can-be-made) comes from guides and item texts.
- Whether crafting changed after these guides were written, for example how items above level 10 are upgraded.
- Who asks the server to repeat its answer.
- Whether anything still uses the old recipe list.

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
