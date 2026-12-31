# The pictures of the maps

This page describes how the game stores the drawn maps, such as the map of Kingsmouth, in its resource database (resource type 1010013), in our own words. The files of the world itself are on the page [Map files](MAP_FILES.md).

How to read it: everything here comes from the data, not from the client's code. We took all 432 records apart by a script, each to its last byte. **Interpretation** means our best explanation, which may be wrong. This page shows none of the pictures.

## In short

- Each record is a row of ordinary **JPEG pictures**, one directly after the other. There is nothing before, between or after them.
- The first picture shows the whole map. The others are square pieces (tiles) of the same map, in several sizes for zooming in.
- 432 records hold 87,392 pictures and take 948 MB. **206 records are exact copies of another record. They take 493 MB, more than half.**

## The number of a record

The number is `layer * 16777216 + map`. The number of the map is the one that the rest of the game uses, for example 3030 for Kingsmouth Town. There are 145 maps. The layers go from 0 to 11, and not every map has layer 0.

What a layer means is only partly clear. We looked at some of them:

- Kingsmouth Town and London have a drawn map in layer 0 and a plain dark one in layer 1. Interpretation: the dark one is for a small map on the screen.
- In Agartha, with 12 layers, the first four are two such pairs. The pairs show different paths.

## Inside a record

| Overview | Levels of tiles, wide x high | Pictures | Records |
|---|---|---|---|
| 512 x 512 | 4x4, 8x8 | 81 | 265 |
| 512 x 512 | 4x4, 8x8, 16x16 | 337 | 135 |
| 512 x 512 | 3x3, 6x6, 12x12, 24x24 | 766 | 16 |
| 341 x 512 | 2x3, 4x6, 8x12, 16x24 | 511 | 16 |

The script found the levels from the number of the tiles.

- Most tiles are 264 x 264 pixels: 256 x 256 and an edge of 4 pixels on each side, which repeats a bit of the next tile. In 41 records the tiles are 256 x 256.
- The smallest level comes first. Inside a level, the tiles go row by row, from left to right.

We tested the order and the edge with Kingsmouth Town. Put together this way, with the edge cut off, two levels show no seams. With the tiles column by column, the seams are plain to see. We did not test the other maps like this.

**There is no table of contents.** To find a tile, a program must go through the pictures before it, or know the places from somewhere else. We do not know how the client does it.

## Is this a waste of space?

- The tiles are not. Online maps work in the same way: a program has to load only the pieces that are on the screen.
- The copies are. For example, the working versions "Sound" and "Cinematics" of the same map each have the full set of pictures.

## Maps without a name

Four map numbers have pictures, but no name in the English text of the game: 108, 3052, 3076 and 3132. Interpretation, from the pictures: 108 and 3076 are versions of Tokyo, 3052 is The Blue Mountain and 3132 The Shadowy Forest.

## Loading screens

These are records of another type, 1010042. We read 149 of them, JPEG and PNG pictures. Most are 2560 pixels wide.

## For anyone who builds a client

This part is our advice. Store each map once, and let the copies point to it. This saves about half of the space, and no picture gets worse. Add a table with the place of each tile.
