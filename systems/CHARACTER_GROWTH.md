# How character growth works

A plain-English description of how a character gets stronger in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version: learning abilities and skills, refunds, passive abilities, augments, decks, how a skill value is worked out, and AEGIS.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of some read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## One system for abilities and skills

The client uses the same kind of object, a "feat", for an ability on the ability wheel and for a level of a skill. Each feat belongs to a numbered page:

| Pages | What they hold |
|---|---|
| 1001 to 1010 | skills of the main weapons, with AEGIS as 1010 |
| 1101 to 1103 | skills of the head, major and minor talismans |
| 1201 and up | skills of the auxiliary weapons |
| 1301 to 1304 | augments: damage, support, healing, survivability |

A feat has a price, given as a list of currencies and amounts. Currency 1 is anima points and currency 2 is skill points.

**How much experience a point needs** (seen in captures): one anima point for every **40,000** experience and one skill point for every **120,000**, so three anima points for one skill point. The step did not change between a new character and one with more than 400 million experience. The server does the sum: it sends the new experience and the new number of points. This fits 518 of the 523 times that points came together with experience. Points can also come from elsewhere, and the server has settings that look like bonus weekends.

The number of skill points you have spent is not stored here. The client adds up the skill-point prices of every skill you have (`0x9c0e90`, read).

## Learning something

Clicking to learn passes the feat to the client's own list (`0xb77ef0`, read). The client then checks (`0x9bf450`, partly read):

1. **Is it for you?** The feat must exist for your character.
2. **Rank.** Your level must be high enough.
3. **Points in the category.** Some feats need enough points spent in their category first.
4. **What comes before it.** A feat can name up to three others that you must already have (`0x654f40`, partly read).
5. **The price.** You must have enough of every currency in the price (`0x9c0be0`, partly read).

Each failed check has its own message on the screen.

There is one more condition for ordinary abilities, but not for skills: a character value that the client calls "power house" must not be 0 (`0x9c0ab0`, partly read).

## Refunds

A feat can be refunded only when all three of these are true (`0x9c0b10`, read):

- it is on a short list of feats that can be given back;
- the "power house" value is exactly 1;
- a certain mark is set on the character. Which mark it is comes from the game's settings.

The client then asks the server with a message that names the feat (`0xb77f30`, read).

Ordinary abilities go onto a list when they are learned while "power house" is 1 (`0x9bef40`, partly read). Interpretation: that is the list used for refunds, and 1 is an early stage of the game. A player remembers that you can probably take your choices back while you pick your first two weapons, and not later. That fits the code, but it has not been tested.

## Passive abilities

There are 8 passive slots. Changing one always takes three steps (`0xb9f810` and `0xb9f870`, read):

1. tell the server that editing starts;
2. equip or remove the ability;
3. tell the server that editing is over.

Equipping is refused when the character is in one of two threat states, when a certain mark on the ability book is not set, or when the ability is not in that book (`0x6730c0`, read). Removing has the first two of these checks (`0x673120`, read). Interpretation: the two threat states mean being in combat, and the mark means that editing has started.

## Augments

There are 7 augment slots, one for each active ability. The client treats them as a separate part of the shortcut bar, so adding and removing an augment goes through the shortcut bar (`0xba3030` and `0xba30b0`, read).

## Decks

A deck is a suggested set of abilities. To claim one, the "power house" value must be 2 or more; otherwise the client only shows a message. The client then sends the deck's number and your faction (`0xf8f840`, read).

## How a skill value is worked out

For a character value such as attack rating, the client does this (`0x65bb20`, read; one helper, `0x65c6b0`, partly read):

1. take the base value;
2. add the bonus for it, if there is one;
3. multiply by the factor for it, if there is one;
4. add what other values contribute to it.

The factor does not touch the part from step 4.

## AEGIS

- There are five AEGIS types, and they have colours in the client: pink, blue, red, gold and black.
- A character has two active AEGIS controllers, one for each weapon. Each weapon has three places for controllers.
- Switching has two choices: which weapon, and up or down through its controllers (`0xb7cec0`, read). There is a message to the server with the same two choices.
- The AEGIS shield has values of its own: its type, strength, greatest strength, healing, and how often it recovers.

## For anyone who builds a server

This part is our advice, not something we read in the client. We do not know how the real server does it. Anyone can change a client, so its checks are only for comfort, and the server has to decide. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- Prices and requirements are in its own data, so the server needs the same data. If they differ, the client offers things that the server refuses.
- Changing a passive ability comes as three messages: start, change, end.

**What the server should check:**

- All five checks for learning, with the server's own count of points. Taking the points and giving the feat should be one step.
- A refund is allowed at this moment, the character has the feat, and nothing else they own depends on it. It should give back what was really paid.
- Changes to abilities happen out of combat and only with abilities that the character has learned.
- A deck is claimed only when it is complete, and only once.

## Still open

- Which message tells the server that something was learned.
- What each "power house" value stands for.
- How an AEGIS controller gains experience.

The layouts of the messages are in [`protocol/proto/LAYOUTS.md`](../protocol/proto/LAYOUTS.md), and the links from the interface to these functions in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
