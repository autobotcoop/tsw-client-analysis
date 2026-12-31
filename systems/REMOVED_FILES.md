# Files that are gone

The Secret World finds its files by number. The data also holds tables with the names that the makers gave to those files. Some names in the tables belong to files that the game no longer has. This page says what we found. It is for anyone who is curious.

How to read it: the names and counts come from the files, compared by a script in one installed copy of the game. "Gone" means that the number of the file is not in the game's list of files. We cannot see when a file was taken out, or why. **Interpretation** means our best explanation, which may be wrong.

## In short

- There are 21 tables of names. Four are empty, so 17 hold names.
- **398 names** belong to files that are gone.
- 34 of them are sounds. We had to work out the names of sounds, and some may be wrong, so this page leaves them out.
- The other **364 names** are exact. Most of them are not lost things.

| What is left in the game | Names |
|---|---|
| A file with the same name, but of another kind | 133 |
| Another version of the same thing, such as one for another distance | 65 |
| Nothing with that name | 166 |

So a missing name does not mean that a thing was cut. For example, one version of the SG550 rifle model is gone, but the rifle itself is still there.

The next four sections are about the 166. A file with quite another name may have taken their place. We cannot see that.

## Shaman icons

14 icons for abilities of a shaman are gone, such as `shaman_ratbones.png`, `shaman_wolfbones.png`, `shaman_locustswarm.png` and `shaman_resurrection.png`.

Interpretation: they come from Age of Conan, which has a class called Bear Shaman. Other files with "shaman" in the name are still in the game. See [Age of Conan leftovers](CONAN_LEFTOVERS.md).

## People

- **Sheriff Bannerman:** two files, `Sheriff_Bannerman_female.idx` and `Sheriff_Bannerman_test_female.idx`.
- **Milosh** and someone called **Red**: a head or body for each.
- **Two Wabanaki heads.** Their textures are still in the game.
- **A test head:** `head_caucasian_male_test.fme`.
- **Old scenes:** `beaumont_mission_01_beaumont.ca`, `beaumont_mission_01_cassandra.ca` and `naonomi_m_story.ca`.

Interpretation: these are early versions. Bannerman, Milosh and Beaumont are all in the finished game.

## Places and things

- **Hell:** an entrance, a tower entrance, two containers, three scaffolding platforms, five portals and five pictures of the sky.
- **London:** three files for the inside of the temple hall.
- **Tokyo:** a pachinko parlour whose name ends in `_final`. The parlour that is in the game has the same name without "final".
- **Small things:** an open soda can, a pair of chopsticks, a screwdriver, and ten descriptions of a green barrel that differ only in four letters at the end.

## Files that look like slips

- `Thumbs.dds`. Interpretation: Windows makes a hidden file called `Thumbs.db` in folders with pictures. This may have been one, swept up with the textures.
- `out copy.dds`, `out_color.dds` and `out_white_ab.dds`
- `4by4playground.dds`
- `60deg.dds`
- `k1545309.dds`

## The other way round: files without a name

A few files are in the game's list, but we found no name for them anywhere. 12 of them are models. They were not stored in our installed copy of the game, so we downloaded them, drew their shapes and compared them with the named models next to them.

**Nine are simpler copies of things that have a name.** They have the same textures and the same or nearly the same size, but fewer triangles. Games show such a copy when a thing is far away.

| Number | Copy of | Triangles in the copy | In the named model |
|---|---|---|---|
| 7718145 | `crane_rails_c_tok` | 482 | 4,784 |
| 7729009 | `prop_dogtag_necklace_nwe` | 25 | 53 |
| 7845707 | `prop_lever_box_vok` | 178 | 356 |
| 7934372 | `npcprop_pizzabox_open` | 202 | 404 |
| 7992798 | `prop_truck_tire_pressure_plate_a` | 46 | 94 |
| 8113856 | `prop_coiled_whip_vok` | 616 | 1,236 |
| 8228696 | `prop_child_bed_wal` | 463 | 929 |
| 8376980 | `prop_arturo_desk_ven` | 929 | 1,860 |
| 8430717 | `prop_orochi_binder_tok` | 66 | 132 |

The desk has the same size and as many triangles as `prop_arturo_desk_ven_lod1`, which is in the game under its own number.

**Three are something else:**

- **7696757 is a city of skyscrapers.** It has a few dozen buildings in blocks, with straight streets between them. The model just before it is called `greybox_timessquare_nyf`. Both have a material called `Funcom` and the same four textures, one of them a checker pattern. A greybox is a rough stand-in that the makers use before the real buildings are ready. Interpretation: this is a smaller version of that Times Square.
- **7719886 is a low wall along a road.** It has a grey texture called `mockup_blank_grey_d.dds`, as the named road wall next to it does.
- **8215225 is a layout of rooms and corridors** with the texture of a Soviet bunker. Interpretation: a draft that belongs with `transylvania_hatchet_falls_blockout_001`, whose files come right after it.

### Does the game use them?

Probably not, as far as we can see. The game finds a model through a small index file that gives its number. None of the 21,249 index files names one of the 12. We also searched the other files for the 12 numbers. They do turn up here and there, as any number does in so much data. But they turn up about as often as made-up numbers or the numbers of their named neighbours, and never beside the number that stands for "model". Pictures, sounds, movements and other models were left out, and we could not look into the encrypted files.

This is no proof. About a fifth of the simpler copies that do have a name are in no index file either, and we do not know how the game finds those.

## Stand-ins that were left in

While a map is being built, its makers fill it with rough stand-ins and swap them for the real thing later. They often say so in the name: "greybox", "blockout", "mockup" or "placeholder". The game still holds 73 models with such a name.

**We found no place on any map for 62 of them.** Some show what was being worked on:

| What | Names |
|---|---|
| A pyramid, 14 pieces: corridors, corners, ends, a slope, an entrance, a lamp room and three puzzle rooms | `blockout_structure_pyramid_..._vok` |
| The Orochi Tower from inside, with its lobby and penthouse | `structure_orochi_tower_interior_..._greybox` |
| Roads, pavements, banks and a moat, some of them marked `chi` | `structure_greybox_...` |
| A museum of the occult and a prison | `blockout_occult_museum_all`, `blockout_prison_platform`, `blockout_prison_background` |
| Downtown Tokyo | `structure_tokyo_downtown_mockup_01` |
| A "mothership" for the vampires' siege | `structure_vampire_siege_engine_mothership_mockup` |
| Three shields for a boss | `boss_shield_placeholder_a`, `_b` and `_c` |

**Eleven are placed on a map.** Seven of these stand only on test maps, on the makers' own copies of a map, or in lists that we could not tie to a map. The other four stand on maps whose names look like part of the game:

| Model | Where |
|---|---|
| `fifth_age_club_greybox_a` | once in the Fifth Age Club; it is the club (see below) |
| `object_mockupcube_cube` | 55 times in The Devore Mansion, as a stepped platform (see below) |
| `object_mockupcube_invisible_cube` | once or twice on each of ten maps, among them The Scorched Desert, The Ankh, The Facility and Hell Fallen |
| `object_mockupcube_invisible_cube_no_coll` | once in The Slaughterhouse |

Interpretation: the invisible cubes are there on purpose, as something that a script or an effect can be tied to without anyone seeing it. "No coll" probably means that you can walk through it.

**The Fifth Age Club looks unfinished in the files we have.** The whole map holds ten objects: the stand-in, eight planets and a background, the last nine borrowed from another place (`ground_zero_...`). The stand-in is one single model, about 131 by 87 units wide and 84 high, and one of its three pictures is a checkered test pattern. We found no other map and no other model with the club's name. The map's description is dated 17 December 2012.

What speaks for "unfinished" is the word "greybox" in the name together with the test pattern. The small number of objects says nothing: a whole place can be one single model, as in the tattoo parlor and in "In the Black". Plain grey, black or white pictures with "mockup" in their name say nothing either, because the makers also used them in places such as Naonomi's Apartment.

**One more map is little more than boxes.** `London_RandomizedMissionInstance`, dated 5 February 2010, holds eight objects, and seven of them are plain blue, yellow and red boxes. By its name it was meant for missions put together at random in London (interpretation).

We found no other trace of such missions. Anarchy Online, an older game by Funcom, had missions made at random, which players could roll again until they liked the reward. Here we searched the readable text in the client, 10,934 interface scripts, the file names and the game's texts for random or generated missions and for a way to roll again. The only hit was the title of this map. The client knows 25 types of mission, and the only one with "random" in its name is `DailyRandomDungeon`, a daily challenge. The game's texts do mention mission terminals, for example for lairs, but not together with anything random. Something that only ran on Funcom's servers would not show up in our files.

**The cubes in The Devore Mansion are a stepped platform.** They lie side by side in three layers: 25 at the bottom, 20 on those and 10 on top. Shelves, runestones and dream catchers stand around them. The cube names no picture of its own.

We do not know whether a player can enter the club or see the cubes. An object can be placed on a map and still be hidden or out of reach, and we have not looked in the game. We also could not read 28 of the 717 lists of placed objects to the end, so a few places may be missing here.
