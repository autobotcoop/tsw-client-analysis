# How much space the game's files waste

The game keeps its data in one large resource database. This page says how much of it is stored twice, and how much smaller it could be. It is for people who want to build a new client.

How to read it: everything here was counted in the files by scripts, in one installed copy of the game. **Interpretation** means our best explanation, which may be wrong.

## In short

The 42 data files take 45.1 GB. They hold 566,427 records.

| What | Records | Size |
|---|---|---|
| Exact copies of another record | 55,095 | 1.5 GB |
| Hidden copies: the same but for their own number | 2,395 | 1.2 GB |
| Gaps that belong to no record | | 1.1 GB |

Together this is about 3.8 GB, or 8%. Another 2.0 GB are [sheets of shading](#sheets-that-are-mostly-empty) that seem to be left over; some of them are copies too. **Compression would save much more:** without copies and gaps, and packed without loss, we estimate about 24 GB instead of 45.

## Copies

Each record has its own place on the disk. No two records share one, also when they are the same. So every copy takes its full size again.

Many records begin with their own type and number. Two copies of the same thing then differ in the first eight bytes, and a checksum of the whole record does not show that they are the same. We compared such records without these bytes, from 1,024 bytes on.

These types waste the most by copies:

| Type | What it is | Copies | Size of the copies |
|---|---|---|---|
| 1000054 | water | 242 of 341 | 1,015 MB |
| 1010013 | [map pictures](MAP_PICTURES.md) | 206 of 432 | 493 MB |
| 1010043 | [stored shading](MAP_FILES.md) of the scenery | 9,892 of 91,128 | 351 MB |
| 1066606 | ground tiles, colour | 480 of 1,143 | 335 MB |
| 1010042 | loading screens | 45 of 149 | 91 MB |

## A lot of no water

180 places have the same water file. It takes 4.2 MB, and its whole grid of 512 x 512 points is zero. This is about 750 MB of no water. Interpretation: a place without water gets an empty file, instead of none.

Some of these places are test maps of the developers. They are still in the files of the game. One of them is called "Joe's_Test_Polygonal_PF_Emporium:_Everything_Must_Go!".

## Sheets that are mostly empty

The shading of the scenery is stored in 91,128 sheets of small tiles, one tile for each object. The lists of the places name 61,876 of them. Their tiles fill only 18% of the space, and the rest of each sheet is stored too. Interpretation: this is why the type packs so well.

**No list that the client reads names the other 29,252 sheets. They take 2.0 GB.** Interpretation: they are left over from older versions of the maps. The client loads a sheet only by such a list.

Twelve of the 65 lists have an older version, which the client does not read. Eight of these are in the installed game and take 200 MB.

## Plants from the workshop

The files hold 164 pictures of grass and flowers, not packed (type 1010217). They take **195 MB**. One of them still has a label at its top: "GREEN PINE BUSH 2 SNOW".

The client does not seem to use them. When it loads the grass of a place, it asks for one ready sheet with all the plants (type 1010218). We read this in the code (`0xc6eb80`, `0xc6e250`, partly read). It does not ask for the 164 pictures there, and their type number does not stand in the program as a plain value. Interpretation: the ready sheets were made from these pictures, and the pictures were left in by mistake.

Of the small pictures that belong to each kind of grass (types 1010210 and 1010211, 184 of each), 39 of each type are for 11 places that have no list of grass any more.

## Compression

We packed up to 150 records of each large type, one by one, with a fast method without loss (zstd, level 3). This is an estimate from samples.

| Type | What it is | Size | Packs to |
|---|---|---|---|
| 1010004 | textures | 11.7 GB | 68% |
| 1010001 | meshes | 9.3 GB | 47% |
| 1010043 | stored shading | 5.3 GB | 9% |
| 1010003 | animations | 2.1 GB | 46% |
| 1000054 | water | 1.4 GB | 9% |
| 1000005 | shapes to bump into | 0.8 GB | 32% |
| 1010013 | map pictures | 0.9 GB | 90% |
| 1020002, 1020003, 1020005 | sound | 3.2 GB | 99% to 100% |

Sound, video and most pictures are packed already, so they hardly get smaller.

## Encrypted records

1,466 records are encrypted, all of type 1000020 (items). They take only 0.3 MB, so they do not matter here.

## For anyone who builds a client

This part is our advice.

- Give each record a checksum of its content **without** its own number. Store each content once, and let several numbers point to it.
- Pack the records one by one with a fast method. Then the client can still load a single record.
- Leave sound, video and JPEG pictures as they are.
- Do not store a grid of zeros. A mark "no water here" is enough.

**What we do not know:** how much slower or faster the game would load with packed files. We did not test this.
