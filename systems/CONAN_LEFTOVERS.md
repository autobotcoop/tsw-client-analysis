# Age of Conan leftovers

Funcom made Age of Conan before The Secret World. Parts of it are still in the files and in the program of The Secret World. This page says what we found. It is for anyone who is curious, and for people who want to build a new client.

How to read it: the names and sizes come from the files, counted by a script in one installed copy of the game. We looked for words from the world of Age of Conan, such as "Cimmeria", "Stygia" and "Tortage". So the counts are of names, not of proven leftovers, and files with plain names are missed. **Interpretation** means our best explanation, which may be wrong.

## In short

- **The program still carries the name.** Its built-in description for Windows says just "Age of Conan".
- **983 files** have a name with such a word. Together they take 61 MB.
- One of them is called `logo_ageofconan_ab.dds`.
- **88 old map headers** are left. 31 have a title with such a word. Where they carry a date, it is 2006 or 2007.
- **12 of the 63 group formations** are named after people and places of Age of Conan.

## In the program itself

These texts stand in `TheSecretWorldDX11.exe`:

| Text | Place | What it looks like |
|---|---|---|
| `Age of Conan` | `0x3760578` | the description in the manifest, a small text that tells Windows about the program |
| `Age Of Conan: Hyborian Adventures` | `0x18f4568` | the full title of the older game |
| `AgeOfConan.log` | `0x18acdd8` | the name of a log file |
| `bugserver.ageofconan.com` | `0x1880280` | a server for bug reports |
| `AgeOfConan.cheetahud.enable` | `0x1950f08` | a switch; we do not know what it did |
| `CONAN`, `CONAN_CD`, `CONAN_SETUP`, `CONAN_SHADERSPATH`, `CONAN_SOUNDPATH` | from `0x18f6d84` | names of settings for folders and the setup |
| `HYBORIANLARGE` | `0x19124c4` | the name of a font, in a line that is shown in red |

The other texts about the program were renamed. Its version information, its dialogs for bug reports and its start picture all say "The Secret World".

Three texts point to Anarchy Online, a still older game by Funcom: `PlayfieldAnarchyEvent_MIN`, `PlayfieldAnarchyEvent_MAX` and a message that begins with `PlayfieldAnarchyFIIR`.

**Interpretation:** the program of The Secret World grew out of the program of Age of Conan, and parts of it are older still. To say how much of the code is shared, one would have to compare the two programs. We have not done that.

## Files by kind

| Kind of file | Files | Size | Examples |
|---|---|---|---|
| Animations | 738 | 46 MB | `aquilonian_brutal_head_6.ca`, `000225_Stygia_Riverboat_lowerd_sail.ca` |
| Skeletons and parts of objects | 79 | 0.1 MB | `000805_Stygia_The_Dreaming_Eel.cs`, `000136_Aquilonia_windmill_animated.cs` |
| Icons | 69 | 0.4 MB | `priestofmitra_condemn_64.png`, `lich_acheronianabomination_32.png` |
| Descriptions of characters and heads | 39 | 0.02 MB | `cimmerianmale_head.xml` |
| Scripts, many of them for sounds | 33 | 0.8 MB | `3d_tortage_cave_prison`, `3d_particles_vanir_horn` |
| Particle effects | 12 | 0.02 MB | `conan_fire_torch.particleeffect` |
| Textures | 8 | 13 MB | `logo_ageofconan_ab.dds`, `conan_fire_camp.dds` |
| Meshes | 5 | 0.04 MB | `agartha_teleport_plane_tortage.fme` |

- **Icons:** 66 of them are 22 pictures in three sizes for abilities of the Priest of Mitra, a class of Age of Conan.
- **Boats:** there are a riverboat, a barge, a rowboat, a warship and a galley from Stygia.
- **Not everything is a leftover.** Interpretation: the five meshes with "tortage" in the name were made for Agartha, a place of The Secret World. The animations of heads and the fire effects may still be in use too. We did not check which of these files the game uses.

## Old maps

The 88 headers hold little more than a name. Some of the titles:

- Tarantia
- Tarantia E3 06
- Aquilonia_ACG02_v1_Outdoor
- Cimmeria_ACG01_v1_Outdoor
- Stygia_ACG01_v1_Outdoor
- Cave of Zelata
- Khopshef Video 8-22-2006
- Tortage Root Clone
- Stygian Galley ReVamp

The maps of The Secret World are described in [Map files](MAP_FILES.md). For its own test maps, see [Test maps](TEST_MAPS.md).

## Group formations

A formation says how a group of characters stands and walks together. The game has 63 of them (type 1010400).

- **12 with names of Age of Conan:** `AssaultBossConall`, `AssualtBossConall2`, `AtzelPetFormation`, `ConallsVanirApproachFormation`, `ConallsVanirAttackFormation`, `DerketoFollowers`, `KhopshefHepKabSlaves`, `KhopshefMerchantFormation`, `TarantiaExchangeFormation`, `ZelataGuardPatrol`, `ZelataOctavia` and `pictvanirformation`.
- **17 with "TSW" in the name**, such as `TSW_Roman_Column` and `TSW_Hell2_Squad`.
- One is just called `horseformation`. Players of Age of Conan could ride, and every formation still has a part for mounted groups.

## The encrypted items: probably not from Conan

The files hold 1,466 [encrypted items](../protocol/RDB_ENCRYPTION.md). One idea was that they come from Age of Conan. We cannot read them, but their numbers speak against it:

| | Lowest number | Middle | Highest |
|---|---|---|---|
| Files with a Conan name | 14,837 | 206,207 | 7,746,435 |
| Encrypted items | 2,353 | 5,181,673 | 5,707,380 |

- 938 of the 983 files with a Conan name have a number below 1,000,000. Only one of the encrypted items has.
- 29 items of the same type are not encrypted. Among them are "Zombie Stun Bait", "Stun Bat" and "Claymore Detonator".

Interpretation: new files got higher numbers, so most of the encrypted items were made later, early in the work on The Secret World. A single one can still be older.

## What we do not know

- Which of these files the game still uses.
- Whether the program still uses the old texts in it, for example the server for bug reports.
- How much code the two games share.
- How many leftovers have names that do not give them away.
