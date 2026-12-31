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
