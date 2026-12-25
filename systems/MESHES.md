# What is inside a mesh file

A mesh is the shape of a thing: a wall, a sword, a coat. This page describes the files that hold these shapes in the game's resource database (resource type 1010001), in our own words. It is a first version.

How to read it: the order of the parts comes from the client's own reading code (`TheSecretWorldDX11.exe`), of which we read the decompiled text in the parts in question. A script of ours then read all 43,225 mesh files that are stored on our computer in the same order, and each came out exactly at its last byte. **Tested** means the meaning of a value was also checked against the shapes themselves, on a random sample. **Interpretation** means our best explanation, which may be wrong. A resource of the index that is not stored on the computer could not be read.

All numbers are little-endian. "Number" means four bytes, unless it says otherwise.

## The file

| Part | What it is |
|---|---|
| number | the resource type, 1010001 |
| number | the mesh's own number |
| number | 1000003 in every file; meaning not known. The client skips it. Skeletons and older animations have 1000002 here |
| one or more meshes | one after the other, up to the end of the file |

The client reads this in `0xc5bb90`. About seven files in ten hold one mesh.

## One mesh

The client reads one mesh in `0xc9e940`.

1. **Version**, a number. It must be below 0x9005. We found 0x7000, 0x9001, 0x9002 and 0x9003; most files have 0x9003.
2. **Textures** (`0xcd2d90`): how many, at most 1023; then for each one its resource type and its number. Before version 0x9000 only the number is there. All of them are ordinary [textures](TEXTURES.md) (type 1010004). Version 0x9004 would add more values to each picture; no file here uses it.
3. **Two numbers**, only from version 0x9002 on. The client reads them and does not use them here. Their meaning is not known.
4. **Material**: the old material number, the size of the block that follows (at most 8192 bytes), and the block. Its text of named values is described in [`MATERIALS.md`](MATERIALS.md).
5. **What a vertex holds** (`0xc9fe00`): how many entries, 1 to 16; the entries, 8 bytes each; then the size of one vertex in bytes. An entry is laid out like Direct3D 9's vertex declaration: stream, place in the vertex, kind of value, method, use, number of the use.
6. **Vertices**: how many, then the vertices.
7. **Triangles**: how many, then three corners for each. A corner is the place of a vertex in the list: two bytes, or four if the mesh has more than 65,536 vertices.
8. **Extra blocks**, in any order, each with a four-letter name.

### What a vertex can hold

The uses follow the numbers of Direct3D 9: place, normal, tangent, binormal, picture places (one or two sets), colour, and for moving bodies the bones and how much each one counts (how they find their skeleton is on the page [Skeletons](SKELETONS.md)). 38 different combinations occur. The most common one holds a place, a tangent, a normal, a colour and one set of picture places.

## The extra blocks

### `INF0`: ready-made results

Version and size, then:

| Value | Meaning |
|---|---|
| four numbers with a point | scale (two) and offset (two) for the picture places. Nearly always 1, 1, 0, 0 |
| number with a point (from version 2) | area of all triangles on the picture. **Tested** |
| number with a point (from version 2) | area of all triangles in space. **Tested** |
| size and data (from version 3) | the light of each vertex: 16 bytes for each place of a small table. **The size of the table is tested**; what the 16 bytes say is not |

The table is as wide as the square root of the number of vertices, rounded up to a multiple of 4, and as high as it then has to be (`0xca51e0`).

Without this block the client works out the two areas itself (`0xcd6ac0`, which its own error message calls "ComputeUVDensity"). **Interpretation:** they tell how sharp a picture must be loaded for a given distance.

### `DPPM`: a simple copy for the depth pass

Before the client draws the colours, it can draw only how far away everything is (see [`DRAWING_A_FRAME.md`](DRAWING_A_FRAME.md)). This block holds a lighter shape for that. If it is missing, the client makes one itself.

After version and size stands how many simple meshes follow, one or two. Each one holds: its vertex kind, the size of a vertex, the number of vertices, the vertices, the number of triangles, the corners. **Tested:** the size of the block fits exactly. The client uses the first of them only, and skips the rest.

### `CLUS`: named groups of triangles

Each group has a first triangle, a number of triangles (two bytes each), two more bytes that are 65535 in every file we tested, one byte that is always 1, and a name. **Tested:** each group begins where the one before it ends; in nearly all meshes the groups together cover all triangles.

**Interpretation:** they are parts of a mesh that can be shown or hidden by name. The client's own debug output has a line "ClusterExcl:" beside them.

### `CUST`: values of a custom material

Only 77 meshes have it. The client reads names and properties from it (`0xca1410`, `0xf2ec70`). We skip its content by its size.

## Reading a mesh yourself

1. Check that the first two numbers are 1010001 and the mesh's own number.
2. Take the size of a vertex from the file, and compare it with the entries. They always agree.
3. Choose two or four bytes for the corners by the number of vertices.
4. Go over an extra block you do not need by its size. `CLUS` version 1 has no size, so read it entry by entry.
5. The file must end exactly after the last block. If it does not, something was read wrongly.

## Still open

- The meaning of 1000003 in the header and of the two numbers after the textures.
- The 16 bytes for each vertex in `INF0`.
- What the vertex kinds of the simple meshes (15, 16 and 17) hold.
- The 65535 and the 1 in `CLUS`, and who asks for a group by name.
- The content of `CUST`.
- 122 meshes have bone numbers but no list of bone names.
