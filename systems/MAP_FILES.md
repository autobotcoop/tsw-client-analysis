# What a map is made of

A place in the game (a zone, a dungeon, a room) is not one file. It is some dozens of files of different types in the game's resource database, tied together by numbers. This page lists them and describes the main ones, in our own words. It is a first version.

How to read it: which part of the client (`TheSecretWorldDX11.exe`) reads which type comes from its machine code. The order of the parts comes from its reading functions, of which we read the decompiled text in the parts in question. A script of ours then read all files of the types described here that are stored on our computer. **Tested** means the meaning was also checked against other files. **Interpretation** means our best explanation, which may be wrong.

All numbers are little-endian. "Number" means four bytes, unless it says otherwise. "Decimal" means a four-byte number with a decimal point.

## In short

- A place has a **number**. Most of its files carry the same number, each under another type.
- A short text, the **description** (type 1070003), says how the place is set up. It names the files with the objects and with the ground, which can be those of another place.
- What stands in the place is a long **list of objects**: model, position, turn and size. All lists together hold 741,279 objects.
- An object is a **model file** (type 1010030), a small text that ties together meshes, materials, collision shape and, if it moves, skeleton and animations.
- The ground is a **grid of heights**.

## The files of a place

There are 660 descriptions in the index. The table shows how many files each type has. In the types marked "twice" nearly every place has a second file, with 1,073,741,824 (hexadecimal 40000000) added to its number. (For the doors and the territories in table form it is about three places in four.) What the second one is for is open.

| Type | What it holds | Files | Written as |
|---|---|---|---|
| 1070003 | the description of the place | 660 | text (XML) |
| 1000060 | the placed objects | 717 | table |
| 1066604 | the heights of the ground | 355 | grid |
| 1066609 | which kind of ground is where | 355 | grid |
| 1066611 | where rain and snow do not reach | 59 | grid |
| 1000049 | lights | 1,318, twice | table |
| 1000059 | areas with their own light | 1,319, twice | table |
| 1000054 | the water | 341 | grid |
| 1000097 | the areas of the sea | 1,311, twice | text (XML) |
| 1010300 | rooms | 394 | text (XML) |
| 1000058 | effects, such as smoke or beams of light | 1,324, twice | table |
| 1000057 | simple things, such as switches | 1,324, twice | table |
| 1000050, 1010506 | territories: named areas on the ground | 1,240 and 1,213, twice | text, and a table |
| 1000070, 1000095 | places and things to climb | 1,317 and 1,313, twice | text (XML) |
| 1000083 | treasures | 1,316, twice | text (XML) |
| 1000519 | pictures laid over walls and ground | 1,169, twice | text (XML) |
| 1000102 | doors | 1,206, twice | table |
| 1000504 | points for scripts, such as sounds | 1,319, twice | table |
| 1000047 | paths of the camera | 1,320, twice | table, mostly empty |
| 1060668 | sky, fog and light of the place | 653 | table with text |
| 1040007 to 1040010 | areas with sounds | 60 to 1,194 | not all looked at |
| 1010220 | the grass: which kinds grow here | 364 | table, mostly empty |
| 1010210, 1010211 | two pictures for each kind of grass. Interpretation: one says where it grows and how thick | 184 each | pictures (PNG, grey) |
| 1010218 | all grass of the place on one sheet | 63 | picture (DXT5) |
| 1010039 | which stored shading belongs to which object | 65 | table |
| 1010043 | the stored shading itself, named by 1010039 | 91,128 | pictures |
| 1000005 to 1000007 | shapes to walk on and bump into | 257 to 464 | see [The ground and the walls](COLLISION.md) |

The names of the classes in the client tell what most of the types are for. For "simple things", "points for scripts" and "areas with their own light" the examples are **interpretation**.

Not all of these files are on our computer. Of the 660 descriptions 201 are; the client fetches the others from the server when they are needed.

### The description

It gives the name of the place, whether it is indoors or outdoors, whether you can ride, the size of the ground, the time of day, and some standard sounds. The entry `statel` names the file with the objects, the entry `tilemap` the files with the ground, the entry `Layers` one or more numbers of places (interpretation: places that belong to it).

**Tested** on the 201 descriptions: the file with the objects is always in the index. For 128 of them it has another number than the place itself. So several places share one set of objects. The ground is in the index for 154.

## The placed objects (type 1000060)

Read by `0x72d730`. After the usual header (type, number, one more number):

| Part | What it is |
|---|---|
| number | version, hexadecimal 5000 to 5004. Four files out of five have 5004 |
| number | how many objects |

Then for each object, in the newest version:

| Part | What it is |
|---|---|
| number, number | type and number of the model. Nearly always type 1010030; 763 objects have type 1010201, which is monster data |
| three decimals | where it stands: x, height, z |
| four decimals | how it is turned (a quaternion) |
| decimal | its size, 1 for about three in five |
| number | which extra parts follow: 1, 2, 4 and 8, added together |
| 12 decimals | only with 1 |
| 7 decimals and a number | only with 2 |
| number | only with 4 |
| nothing | with 8: a plain yes |
| number | |
| number, then 24 bytes each | a list, which this client reads and throws away |

Older versions leave some parts out: the type before 5002, three of the parts of "2" before 5002, the last number before 5003, the list before 5004. Version 5000 has 16 decimals (a matrix) in place of position, turn and size.

**Tested:**

- All 726,751 turns have the length 1, as a turn must.
- On the 128 maps whose heights are stored here, 138,262 of 270,054 objects stand within 3 units of the height of the ground below them. With x and z exchanged only 53,018 do. The others are on roofs, walls, tables or in the air.
- 670,340 of the 741,279 models are in the index. The missing ones are mostly in files of old versions; not one model of version 5000 is still there.

Of the 55 files of version 5000, 28 are written in an older way, in groups, which the function above does not read correctly. **Interpretation:** they are left over and never used.

## The model (type 1010030)

A short text (XML) after the usual header, read by `0xc5c7b0`. There are 21,249. The files in the database that end in `.idx` are these.

| Entry | What it names | Models that have it |
|---|---|---|
| `RenderMesh` | a [mesh](MESHES.md), with the box around it | 21,169 |
| `RenderSkinnedMesh` | a mesh that bends | 67 |
| `GeometryLod` | simpler meshes for greater distances | not counted |
| `Materials` | the materials, each with its textures and values | not counted |
| `CollisionMesh2` | the shape to bump into, type 1010060 | 12,605 |
| `Skeleton` | the [skeleton](SKELETONS.md) | 179 |
| `Animation` | animations | 190 |
| `Attractors` | points where something can be fixed, type 1010031 | 716 |
| `MeshList` | other models that belong to it | 4,176 |

**Tested:** nearly all files that are named are in the index (109 of about 63,000 are not). For 108 models we could compare skeleton and meshes: the skeleton always has **all** bones that the meshes ask for. With the skeleton of another model that is so for only 5. So this file is where mesh, skeleton and animations are tied together, for things that are placed in the world. Characters are put together in another way, see [Making a character](CHARACTER_LOOKS.md).

13 of the files are not correct XML.

### Fixing points (type 1010031)

A number (hexadecimal 10000), the count, then for each point: a name (number for its length, then the letters), a turn (four decimals) and a place (three decimals). Read by `0xd9f7c0`. The names say what the point is for, such as a weapon at the back. The client brings each turn to the length 1 itself; 135 of 2,823 need it.

## The ground

**Heights (type 1066604).** Four letters `GHM1`, width, depth, a decimal *s*, then one number of two bytes for each point, and at the end two decimals for the distance between points (always 1). Read by `0x538610`. The height is the stored number times *s* / 256. Row after row; along a row x grows, from row to row z. **Tested** with the placed objects, see above. The grids have 513, 1,025 or 1,537 points to a side: always one more than a multiple of 512, the size of the [ground pieces](GROUND_GRASS_WATER.md). The client also knows an older, packed form.

**Kinds of ground (type 1066609).** Four letters `CTM1`, a list of 256 kinds, width, depth, then one byte for each point that says which kind it is. Read by `0x538ca0`. A kind is two bytes for its version and one to three bytes. The client uses this for [collision](COLLISION.md); interpretation: steps on grass and on stone sound different. 13 files have an older form with the header and packed points (zlib).

**Rain and snow (type 1066611).** The number 1, width, depth, one decimal for each point. Read by `0xc61340`. Interpretation: the height above which rain falls freely.

**Relief of a ground material (type 1000069).** Not a part of one place, but of the materials that the ground is painted with. After the header the number 1, then width and height (256) and one byte for each point, then the same again for each smaller size down to one point. After that a picture of normals with 512 points to a side, packed as `MIXD` (see [Texture files](TEXTURES.md)), here with the **largest size first** and without letters. After each part stands the number 1 as a check. Read by `0xc5b160`, `0xc5b030` and `0xc56c10`. The client builds the picture at only half its size: it jumps over the largest one.

## Light, water and small lists

**Lights (type 1000049).** Read by `0xc607c0`. After the header the number -1, a version (1 to 7) and the count. For each light: a name, its colour, its place, how far it reaches; newer versions add the shape (such as spot or rectangle) and more values; interpretation: some of them are for flickering, as of a fire. All files together have 194,390 lights. If the number -1 is missing, it is the count, and the file has the oldest form.

**Areas with their own light (type 1000059).** Read by `0xc5a180`. A name, a place, and a box cut into cells; each cell has a list of numbers. Only 74 such areas exist.

**Water (type 1000054).** Read by `0xc629a0` and `0xcda090`. A short header, then a grid of 512 x 512 points with 16 bytes each: four numbers of two bytes and two decimals. With 4 MB each, these are among the largest map files. What follows the grid is a mesh; in 192 of 341 files only 12 bytes are there, interpretation: an empty one. We have not read it.

**Effects (type 1000058).** Read by `0x72cec0`. The count, then for each: a name (two bytes for its length), a number, place, turn, size. All 68,500 turns have the length 1.

**Simple things (type 1000057).** Read by `0x728040`. The count, then for each: a version, a name, place, turn, and more numbers. All 17,314 turns have the length 1.

## Stored shading (types 1010039 and 1010043)

Much of the soft shading on the scenery is stored in files. The client opens the index of the place by its number (`0xc1cfc0`), reads it (`0xd4a730`), and loads the sheets that it names (`0xd4a550`). In its error messages the client calls this part `FAOGen`. Interpretation: AO stands for ambient occlusion, the usual name for the darker light in corners and where things touch the ground. The client also has a setting for shading of this kind that it works out while you play (`SSAO`).

A **sheet** (1010043) begins with three numbers: 6, width and height. Then comes one byte for each point. A sheet holds many small tiles of one size.

An **index** (1010039) begins with five numbers: the version (6), the number of groups, of groups for the ground, of objects, and of rows for the ground. Then follow:

- for each group six numbers: how many tiles, width and height of a tile, width and height of the sheet, and the number of the sheet;
- for each object a key of eight bytes, two numbers, its group and its tile;
- for each row of the ground four numbers.

**Tested** on all 65 indexes; ten of them we downloaded from the update server. 53 have version 6, and each of these ends at its last byte. They name 61,876 sheets. All of these are there and have the size that the index says. The indexes list 661,016 objects, and the groups of objects have exactly 661,016 tiles.

The other twelve have version 5. Most of them belong to these places: Seoul, The Scorched Desert, The Polaris, Shambala, Lair of Darkness, Safehouse, Dimir Farm Cellar, The White Temple in Valley Of The Kings 2, and Dojang_Instance_Art. The others are two test places and one without a name. The client stops reading at any version but 6. Interpretation: these places are shown without the stored shading. No index of version 6 names the other 29,252 sheets. Interpretation: they are left over from older versions of the maps.

## How many files were read to the end

| Type | Stored here | Read to the last byte |
|---|---|---|
| 1000060 objects | 717 | 689 (the others: 28 of the oldest form) |
| 1066604 heights | 128 | 128 |
| 1066609 kinds of ground | 355 | 353 (two unpack to slightly less than they should) |
| 1066611 rain and snow | 59 | 59 |
| 1000069 relief | 176 | 176 |
| 1000049 lights | 1,318 | 1,318 |
| 1000059 areas | 1,319 | 1,319 |
| 1000054 water | 341 | all but the mesh at the end |
| 1000058 effects | 1,324 | 1,323 |
| 1000057 simple things | 205 | 205 |
| 1010031 fixing points | 1,001 | 1,001 |
| 1010039 indexes of shading | 55, and 10 downloaded | 53 (the others: 12 of an older version) |

## Still open

- What the extra parts of an object (1, 2, 4, 8) mean.
- The mesh at the end of the water files, and the meaning of the numbers in its grid.
- What the second file of each place is for.
- The exact form of the doors, the points for scripts, the second form of the territories, the grass and the sky.
- The files 1010012 and 1010013 (`MTIL`), which seem to belong to the ready-made pictures of the ground.
