# What is inside a texture file

A texture is a picture that is laid on a shape: stone, cloth, skin. This page describes the texture files in the game's resource database (resource type 1010004), in our own words. It is a first version.

How to read it: the order of the parts comes from the client's own reading code (`TheSecretWorldDX11.exe`), of which we read the decompiled text in the parts in question. A script of ours then checked the files that are stored on our computer: 24,608 of 24,617 have exactly the size that this description gives, or are an ordinary picture file. The nine others are at the end of the page. **Tested** means the meaning was also checked against the content of a sample. **Interpretation** means our best explanation, which may be wrong. About a third of the textures in the index is not stored on the computer, so we could not check those.

All numbers are little-endian. "Number" means four bytes, unless it says otherwise.

## In short

- Nearly every texture is in Funcom's own format, which begins with the letters `FCTX`. It is only a thin wrapper around packings that every graphics card knows.
- One file can hold up to three pictures of the same surface: its **colour**, its **normals** (which way each point faces) and its **gloss** (how shiny it is). In practice a file holds either the colour, or normals and gloss together.
- The names in the database end in `.dds`, but the files are not DDS files.

## Which format a file has

Unlike meshes and skeletons, a texture file has no header with its type and number. The client looks at the first four bytes (`0xdb4af0`, and an older loader in `0xc64360`):

| First bytes | Format | Files of type 1010004 |
|---|---|---|
| `FCTX` | the game's own format | 24,445 |
| PNG mark | an ordinary PNG picture | 42 |
| `DDS ` | an ordinary DDS picture | 19 |
| anything else | tried as another ordinary picture format, mostly TGA | 102 |

## The `FCTX` format

| Part | What it is |
|---|---|
| four letters | `FCTX` |
| number | version. All files have 2. The older loader also knows version 1 |
| number | which pictures are inside: 1 = colour, 2 = normals, 4 = gloss, added together |
| two bytes, two bytes | width and height |
| one byte, one byte | how many sizes, twice. The client refuses the file if they differ |
| two bytes | 0 |
| the pictures | in the order colour, normals, gloss; only those that are inside |

Each picture begins with four letters for its packing, then the data follow (`0xdecd50`). The client's own messages call the three kinds "Colour", "Normal" and "Gloss".

### Sizes: the smallest first

A picture is stored several times, each time half as wide and half as high as the one before. The small ones are for things far away. In the file **the smallest comes first** (`0xdecb00`). In a DDS file it is the other way round.

This lets the client begin with the small sizes, which are read quickly, and add the large ones later (`0xded0b0`, `0xded310`). **Interpretation:** this is why a surface can look blurred for a moment and then become sharp.

About three textures in four go down to a single point. The others stop earlier.

### Packings

All of them store the picture in blocks of 4 by 4 points. A size that does not fill its last block still takes the whole block.

| Letters | Bytes for a block | What it holds | Name in Direct3D 11 | Where it occurs |
|---|---|---|---|---|
| `DXT1` | 8 | colour | BC1 | most colour pictures |
| `DXT5` | 16 | colour and transparency | BC3 | the other colour pictures |
| `ATI1` | 8 | one value | BC4 | gloss |
| `ATI2` | 16 | two values | BC5 | normals; the client knows it, but no file uses it alone |
| `MIXD` | 6 + 16 | normals, stored twice | the 16 bytes are BC5 | normals |

### `MIXD`: normals, stored twice

For each size there are first 6 bytes for every block, then 16 bytes for every block. The 16 bytes are ordinary `ATI2`. This client uses only them and jumps over the 6 bytes.

In most files the 6 bytes are all zero. Where they are not, they hold the second of the two directions once more, only coarser:

- The first two bytes are two end values of 6 bits each. The lower 6 bits are the first one.
- The other four bytes choose for each of the 16 points between the two ends and two values between them.

**Tested** on 60 files: decoded in this way, the values lie on average about 2 or 3 steps out of 255 from the second direction, and about 20 from the first.

**Interpretation:** this is for old graphics cards that cannot use `ATI2`. The older client could build a `DXT5` picture from the first half of the 16 bytes and these 6 bytes, without packing anything again.

A normal has three directions, but only two are stored. **Interpretation:** the third is worked out when drawing, because the length is always 1.

## Textures that come from the server

The client also has code that unpacks textures from an even smaller form, and writes them out as `FCTX` (`0x91dda0`; its messages call it "Redux"). For `MIXD` it writes zeros in place of the 6 bytes. **Interpretation:** this is why most files have only zeros there.

## Other types with the same pictures

| Type | What stands in the files | Header with type and number |
|---|---|---|
| 1010006 | `FCTX` with colour | yes |
| 1000096 | `FCTX` with normals and, in all but one, gloss | yes |
| 1066606 | `FCTX` with colour, always 1024 points | no |
| 1066603 | PNG | yes |

All stored files of these four types read to their end as well.

## Reading the files yourself

1. If the first number is the resource type, skip twelve bytes.
2. For `FCTX`, work out the size of each step: width and height halved as often as needed, at least 1; divided by 4 and rounded up; times the bytes for a block.
3. To make a DDS file, write the sizes in the opposite order, the largest first. For `MIXD` leave out the 6 bytes of each block.
4. After the last picture the file must end. If it does not, something was read wrongly.

## Still open

- One `FCTX` file is much longer than its header says.
- What the newer loader does with a file that begins with `NORM`. Eight files do. The older loader knows this mark, but only to refuse the file (`0xc59150`). **Interpretation:** they are left over from an earlier time.
- How the smaller form from the server is built.
- How the shaders use the gloss.
