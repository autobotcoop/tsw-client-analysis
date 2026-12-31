# Equipment and items

Every item we could find in the game's files, with its values and its text, as tables that open in a spreadsheet. The names and descriptions are the game's own text and belong to Funcom. The rest of this page is ours.

| File | What is in it |
|---|---|
| [`equipment.csv`](equipment.csv) | 21,944 items with a name that belong to a kind of equipment: weapons, talismans, glyphs, signets and AEGIS parts. Each value has its own column. |
| [`all_items.csv`](all_items.csv) | All 107,870 item files, with all the values an item changes in one column. 460 of them could not be read; they are listed with a note. |

The folder [`calculator`](calculator/) holds a page that adds up a weapon, seven talismans and their glyphs and shows the combat power, critical chance, protection and health. Its data (`gear.json`) are 14,019 items and glyphs from `equipment.csv`, without signets, AEGIS parts, test items and rows that look the same. It also shows about how hard a normal hit of 195 weapon abilities is with that gear (`abilities.json`: the names and the attack lengths; how this was tested, and which numbers are less certain, is in [`COMBAT.md`](../systems/COMBAT.md)). You can add 21 passives that raise these hits by a fixed amount (`passives.json`). You can also switch on four effects of a fight: Exposed, Vulnerable, No Contest and Lethality. **[Open the calculator](https://autobotcoop.github.io/tsw-client-analysis/equipment/calculator/)** in your browser; nothing has to be installed.

The folder [`wheel`](wheel/) holds a copy of the game's ability wheel. Click a cell to read its seven abilities with their prices and full texts, or search all 560 (293 active, 267 passive) by name, effect or weapon. The main and the auxiliary weapons are there; the augments are not yet. The size of a hit or heal is shown as a multiplier, because the real amount depends on the gear. In 20 texts, at least one number is shown as [?] because we could not work it out from the game's files. **[Open the ability wheel](https://autobotcoop.github.io/tsw-client-analysis/equipment/wheel/)** in your browser.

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
- **2,692 glyphs and 639 signets have no values here.** How the signets work is told [below](#signets). The glyphs are most likely crafted ones that are not attached to an item yet: they have no size, and their text only says "minor", "moderate" or "major". 2,690 of the 2,692 have a glyph of the same name, tier and quality with values in each of the three sizes. In our captures the player owned 25 different ones and wore none.
- **Glyphs come in three sizes** (seen on the worn gear in our captures): one for weapons and the head, one for neck, wrist and finger, one for luck, waist and occult. "Upgradable" glyphs were only on "Custom" items.
- Rolled or crafted items are put together from up to three rows: the item itself, a glyph and a signet.

*Corrected on 2026-12-31:* nine signets ("of Hunger", "of Harmony" and "of Security") stood here with the value 0. They now show 0.01, 0.02 or 0.03, which is 1%, 2% or 3%.

## Signets

The 666 signets are of five kinds:

| What the file holds | Signets |
|---|---|
| A link to an ability | 309 |
| Nothing but the text. These are the loose ones, named "Signet of ..." | 273 |
| More damage for one kind of attack | 54 |
| A value it changes. Only these have an amount in the tables | 27 |
| A lower chance that your attacks are evaded | 3 |

- **Loose and attached signets are separate rows.** Every loose "Signet of ..." has a partner named "of ..." with the same power level and the same numbers in its text.
- **The damage bonus is stored in hundredths of a percent:** 450 means 4.5%. The tables do not show it, but the text does. 45 of the 54 texts name the bonus in one way that we could compare, and all 45 fit.
- **For signets with an ability, go by the text.** Most numbers in these texts are not in the ability records that we followed. They may be known to the server only (interpretation).

## AEGIS parts

There are 772: 180 disruptive and 91 protective controllers, 408 capacitors and 93 modules. The names carry a version from 1.0 to 3.9, and the amounts rise with it:

| Version | Damage converted (disruptive) | AEGIS healing (disruptive) | Shield strength (protective) |
|---|---|---|---|
| 1.0 to 1.9 | 5% to 13.1% | 30 to 98 | 510 to 1,050 |
| 2.0 to 2.9 | 14% to 21.2% | 140 to 353 | 1,500 to 3,600 |
| 3.0 to 3.9 | 22.8% to 30% | 405 to 765 | 4,200 to 6,900 |

- **These amounts are the same for Psychic, Demonic and Cybernetic.**
- **Protective controllers have one more value that is not the same, "value 2000678":** 165 for Psychic, 110 for Demonic and 55 for Cybernetic in version 1, twice that in version 2 and three times that in version 3. It is probably the strength that the shield gets back each time (interpretation).
- **Almost every capacitor raises one of the three amounts in the table above.**
- **Modules work through abilities,** and their text says what they do.
