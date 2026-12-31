# Test maps in the game's files

The developers left many of their own maps in the files of the game. Players never see them. This page says what is there. It is for anyone who is curious, and for people who want to build a new client.

How to read it: the names and sizes come from the files, counted by scripts in one installed copy of the game. We sorted the maps by words in their names, such as "test" or "clone". So the counts are close, not exact. **Interpretation** means our best explanation, which may be wrong.

## In short

The game calls a map a playfield. The files hold names for 628 of them, and 588 of these have map files in our copy.

| Group, by the words in the name | Names | With files | Size |
|---|---|---|---|
| Test maps and prototypes | 137 | 119 | 218 MB |
| Copies, backups and old versions | 30 | 24 | 116 MB |

The size counts only the files that belong to one map, such as its ground, water and shapes to bump into. Textures and meshes are shared, so they are not in it.

## Maps for one test

Many names say what the map was for:

| Number | Name |
|---|---|
| 42 | Coders Testpf. Keep it clean |
| 47 | Monster Spawn Testbed |
| 48 | Culling calibration playfield |
| 60 | Green_Screen_Marketing_Renders |
| 6145 | Quest Task fail test |
| 9999 | TEST |
| 30345 | Photoshoot_PF |
| 30510 | Ocean test |
| 30591 | Modular Dungeon Prototype |
| 30654 | TEST Agartha_Hub_Strange_Collision |
| 30732 | Ability Test Lab |
| 30733 | System Test Lab |
| 30955 | Clothing_Playfield |
| 30956 | NPC_Playfield |
| 31022 | collision_testing |
| 31333 | Height Test |
| 34110 | Audio - Footsteps Playfield |

Three more are for measuring speed in the PvP maps: "Profiling - El-Dorado", "Profiling - Shambala" and "Profiling - Stonehenge" (30010 to 30012).

## Maps of one developer

Many developers had a map of their own, with their name in it. Some have fine titles:

- "Frode's Playfield of Tranquility" (30222). There is also "Frode's Empty Playfield" (30220).
- "Graeme's Scratchland" (30600)
- "Henry's Test Playfield of Great Justice" (31030) and "Henry's Sewer" (31034)
- "Leifs Playground" (30650)
- "The Secret World of Oystein" (81)

Others are plain, such as "Greg Test" (30590), "Jay's Test Playfield" (30720), "Tanya's test pf" (30980) and "Tim's test PF" (31020).

We show a name only where it is just a first name. Two good titles, given here without the name, are "Rainbowland" (30760) and "House of Broken Leets" (31339).

Our favourite is number 19: "Joe's_Test_Polygonal_PF_Emporium:_Everything_Must_Go!".

## Copies and old versions

- "The Ankh Art - Hacked" (5084) and "The Ankh Art - GoodHacked" (5085).
- "DELETEME Ottoman Cave" (6456) and "DELETEME Ottoman Cave 2" (6457). Nobody deleted them: both still have files.
- "Test playfield DELETE" (42400). This one is gone. Only its name is left.
- "Blue Mountain Clone - Summonner Script Bug" (6157). Interpretation: a copy of the Blue Mountain, made to find one bug.
- "Hotel Wahid Basement (obsolete)" (6250) and "al-Merayah Sewers (obsolete)" (6253).

## Work versions of real maps

Many real maps have more than one entry. Kingsmouth Town (3030) also has "Kingsmouth Town - Art" (3031), "New England 1 - Sound" (3032) and "New England 1 - Cinematics" (3036). Interpretation: the teams for art, sound and film scenes each worked in their own version. These are not in the table above.

## What we do not know

- Whether these maps still work. We did not load any of them.
- Whether a map is complete. "With files" means that at least one map file is there.
- How the developers used them. A name is no proof.

In the game, the server says which map to load (see [World loading](WORLD_LOADING.md)). Interpretation: a player cannot go to these maps alone, but a new server could try to send a client there.

Many places share one empty water file. See [Wasted space](WASTED_SPACE.md).
