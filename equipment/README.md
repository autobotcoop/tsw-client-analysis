# Equipment and items

Every item we could find in the game's files, with its values and its text, as tables that open in a spreadsheet. The names and descriptions are the game's own text and belong to Funcom. The rest of this page is ours.

| File | What is in it |
|---|---|
| [`equipment.csv`](equipment.csv) | 21,944 items with a name that belong to a kind of equipment: weapons, talismans, glyphs, signets and AEGIS parts. Each value has its own column. |
| [`all_items.csv`](all_items.csv) | All 107,870 item files, with all the values an item changes in one column. 460 of them could not be read; they are listed with a note. |

The folder [`calculator`](calculator/) holds a page that adds up a weapon, seven talismans and their glyphs and shows the combat power, critical chance, protection and health. Its data (`gear.json`) are 14,019 items and glyphs from `equipment.csv`, without signets, AEGIS parts, test items and rows that look the same. It also shows about how hard a normal hit of 195 weapon abilities is with that gear (`abilities.json`: the names and the attack lengths; how this was tested, and which numbers are less certain, is in [`COMBAT.md`](../systems/COMBAT.md)). You can add 21 passives that raise these hits by a fixed amount (`passives.json`). You can also switch on four effects of a fight: Exposed, Vulnerable, No Contest and Lethality. **[Open the calculator](https://autobotcoop.github.io/tsw-client-analysis/equipment/calculator/)** in your browser; nothing has to be installed.

48,107 of the items have a name, and 10,536 have a description or another text.

## The columns

| Column | Meaning |
|---|---|
| item | the number of the item in the game's files |
| kind | what the game calls this kind of item |
| power tier | 1000 common, 2000 uncommon, 3000 rare, 4000 epic (the names come from the client). Higher numbers have no name there. |
| quality level | 0 to 11 in this table; not every item has one |
| power level, sub rank, places | the plain numbers from the file. "Places" says where the item can be worn. |
| description, more text | the game's own texts, without colors and line breaks. Where the game fills in a number, a sign like `%d` stands. |

The other columns are named as in the client. Some of those names differ from the words on the screen:

- **ProficiencyRating** is the attack rating of the [damage formula](../systems/COMBAT.md#the-damage-formula).
- **Life** is health.
- **AttackRating** is probably what the game shows as hit rating (interpretation).
- "value 2000189" and the like have no name in our list. From their neighbors, 2000189 is probably AttackRatingMagic, 2000204 CritRatingRanged and 2000158 EvadeRatingRanged (interpretation).

Many ratings come in a row of three or four, for magic, melee, ranged and sometimes healing. For attack rating and hit rating, the three are the same in every item of the table that has them.

## Do the amounts count as they stand?

For health, yes (**tested** in our captures). The server sends the health of the player, and at full health it is a fixed value of the character plus the health of everything worn. This fitted exactly for six different sets of gear.

The other values are entries of the same kind in the file, so they most likely count the same way (interpretation). We have not tested them.

## What to keep in mind

- **Not every row was ever in the game.** Some are test items or old versions, and names like "XX_PROMO" show it for a few of them. The files do not say which ones players could get.
- **The same name often stands in many rows**, one for each quality level or mix of values.
- **2,692 glyphs and 639 signets have no values here.** Signets work through abilities, and their text says what they do. The glyphs are most likely crafted ones that are not attached to an item yet: they have no size, and their text only says "minor", "moderate" or "major". 2,690 of the 2,692 have a glyph of the same name, tier and quality with values in each of the three sizes. In our captures the player owned 25 different ones and wore none.
- **Glyphs come in three sizes** (seen on the worn gear in our captures): one for weapons and the head, one for neck, wrist and finger, one for luck, waist and occult. "Upgradable" glyphs were only on "Custom" items.
- Rolled or crafted items are put together from up to three rows: the item itself, a glyph and a signet.
