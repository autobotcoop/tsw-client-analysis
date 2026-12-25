# Skeleton and animation files, and how a mesh hangs on them

A thing that moves needs three files from the game's resource database: a mesh (its skin), a skeleton (its bones) and animations (how the bones move). This page describes the skeleton files (resource type 1010002) and the animation files (type 1010003), and what ties the three together, in our own words. The mesh file has [its own page](MESHES.md); how the client chooses and mixes animations is on the page [Animation](ANIMATION.md). It is a first version.

How to read it: the order of the parts comes from the client's own reading code (`TheSecretWorldDX11.exe`), of which we read the decompiled text in the parts in question. A script of ours then read all 1,031 skeletons and all 13,049 animations in the same order, and each came out exactly at its last byte. **Tested** means the meaning of a value was also checked against the files: the skeletons and meshes all of them, the animations on a random sample of 900. **Interpretation** means our best explanation, which may be wrong.

All numbers are little-endian. "Number" means four bytes, unless it says otherwise. A name is a number (its length) and then the letters. A **turn** is a quaternion: four numbers that say how something is rotated. A **place** is three numbers: x, y and z.

## In short

- Everything is tied together by the **names of the bones**. A mesh lists the names it needs, a skeleton has them, and each track of an animation belongs to one.
- The client does not compare the names letter by letter. It makes one number from each name and compares the numbers. The newest animation files hold only this number.
- So any mesh and any animation fit a skeleton if it has bones with the same names.

## The skeleton file

The client reads it in `0xc59e50` and `0xc99850`.

| Part | What it is |
|---|---|
| three numbers | the type 1010002, the skeleton's own number, and 1000002 in every file |
| number | version: 0x10000, 0x20000 or 0x30000 |
| number | how many bones |
| the bones | one after the other, see below |
| 16 bytes | only in version 0x30000: one bit for each bone, see below |

One bone:

| Part | What it is |
|---|---|
| name | the name of the bone |
| one byte, from version 0x20000 | 1 if it is an "attractor", else 0. In older files the client looks for this word in the name instead. **Tested:** the byte is 1 exactly when the word stands in the name |
| turn and place | how the bone stands when nothing moves it, seen from the bone it hangs on |
| number and list | how many bones hang on this one, and their places in the file |

**Tested:** each bone hangs on one other bone at most, and always comes after it in the file. Nearly all skeletons have one bone that hangs on nothing.

**Interpretation:** an attractor is not a real bone but a fixed place where something can be hung, such as a weapon.

### The bit for each bone

Far away from the camera the client leaves some bones out (see [What is drawn](WHAT_IS_DRAWN.md)). It then moves only those whose bit is 1 (`0xcbb080`, `0xcbba50`).

Files before version 0x30000 do not hold the bits, so the client works them out: it leaves out small bones near the ends of the skeleton, but never an attractor (`0xc99850`). For an old skeleton with more than 128 bones the code wants to read the bits from the file, but the 37 files of this kind end before them. We did not check what the client gets then.

## The animation file

The client reads it in `0xc59c30` and `0xc951d0`.

| Part | What it is |
|---|---|
| three numbers | the type 1010003, the animation's own number, and 1000002 (version 0x10000) or 1000003 (the others) |
| number | version: 0x10000, 0x20000 or 0x30000 |
| number with a point | the length in seconds. **Tested:** nearly always the time of the last key |
| number | how many tracks, at most 512 |
| the tracks | one for each bone that is moved |

A track holds keys. A key says how the bone stands at one moment, seen from the bone it hangs on. A track can have at most 5,912 keys.

| Version | One track |
|---|---|
| 0x10000 | name; how many keys; for each key: time, turn, place |
| 0x20000 | name; how many places, all their times, all the places; how many turns, all their times, all the turns |
| 0x30000 | the number made from the name; how many places, the places; how many turns, the turns |

Version 0x30000 saves space in three ways:

- **No times.** The keys are 0.04 seconds apart, so 25 for each second.
- **Small turns.** Each of the four numbers takes two bytes and is divided by 32767.
- **No name**, only its number.

If a turn is all zeros, the client takes the one before it.

**Tested:** the times always rise (but for one track), the turns have length 1, and nearly all tracks belong to a bone that some skeleton has.

## The number made from a name

The client starts with 0x811C9DC5. For each letter it multiplies by 0x1000193, keeps the lowest 32 bits, and then mixes the letter in with XOR. This is the well-known FNV-1 method. Capital and small letters count as different here.

It does this for every bone of a skeleton (`0xc9a180`) and for every name in a mesh (`0xcd2d90`). When an animation is put on a skeleton, the client looks up the bone for each track once and keeps it (`0xc96a40`). A track without a bone is skipped.

## How a mesh hangs on a skeleton

1. The material text of the mesh lists its bones: `g_Bone0`, `g_Bone1` and so on, each with a name (`0xcd2d90`).
2. A vertex holds up to four bone numbers, one byte each, and how much each of them counts, also one byte each.
3. A bone number is **twice** the place in the list. So 6 means `g_Bone3`.

**Tested** on all 6,849 meshes with such a list: every bone number that counts for something is even and stays inside the list. In all but one of them, one skeleton has all the names. In 33 meshes the number 254 also occurs.

**Interpretation:** the number is doubled because each bone takes two rows in the table for the graphics card. 254 means "no bone".

Which skeleton belongs to a mesh does not stand in the mesh file. Often several fit: the names of 5,803 lists are in more than one skeleton. The choice is made by the data that puts a character or thing together. For characters it is the body file, see the next part. For things that are placed in the world it is the [model file](MAP_FILES.md).

## Which files belong to a body

The server sends one number for the body of a character (`monster_data`). Everything else follows from it:

1. **The body file** (type 1010201, called "monsterdata") is a short XML text. There is a second, binary copy of each (type 1010514). The client tries that one first and takes the text if it is missing (`0x8c4a10`). The file names an animation system, a skeleton and the meshes (`0x8e1f90`). It also names sounds, effects, ways of moving and the material of the body.
2. **The animation system** (type 1010200, called "animsys") names a skeleton as well, and every animation with its number, length and rules. A second part, the "tree", says which animation stands for which name, such as `movement_onfoot_idle`. It can make exceptions for a single body or a looks package. The page [Animation](ANIMATION.md) tells how the client chooses.
3. **The skeleton is taken from the animation system** (`0x8c7720`), not from the body file. The two name different skeletons in only 23 bodies. In 4 of these, a mesh fits only the skeleton of the animation system, and in none only the other one.
4. **The meshes** are given by number: usually an index file (type 1010030) that points to the mesh, sometimes the mesh itself. A body can have none; then all it shows comes from [looks packages](CHARACTERS_ON_SCREEN.md) (interpretation).

Many bodies share an animation system, and many systems share a skeleton. One skeleton, number 3013282, is named by 470 of the 1,688 bodies.

**Seen in captures:** all players have one of two bodies, 4445241 (`human_male`) or 4445240 (`human_female`), and both use this same skeleton. The server sent 424 different bodies for monsters and people of the story. All 424 are in the files.

**Tested on all bodies:**

- 1,614 bodies have their animation system. For the other 74 it is not in the database. They look like leftovers from an older game (interpretation), but the server did use one of them: an old treasure chest, whose mesh is missing too.
- 2,026 of 2,087 meshes have all their bones in the skeleton. The other 61 have some more. Among them are many heads and assassins.
- 12,765 of 14,973 animations have all their bones in the skeleton. The client skips the tracks of the others.
- Every name in a tree leads to an animation in the list. For 167 of the 15,439 entries in the lists, the animation file is not in the database.

## Reading the files yourself

1. Read the skeleton. Go through the bones in the order of the file: the bone that carries one always comes first.
2. For each moment, take the turn and place of each bone from its track. A bone without a track keeps the values of the skeleton.
3. Combine each bone with the one it hangs on.
4. Find the bones of the mesh by name. Leave out bone numbers that do not count for anything; they can be anything.

## Still open

- What the client does with an old skeleton of more than 128 bones.
- What the client does with the 61 meshes that name bones the skeleton does not have.
- 122 meshes have bone numbers in their vertices but no list of names.
- What 254 does when it counts for something.
