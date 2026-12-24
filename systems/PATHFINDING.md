# How the client finds a way

A plain-English description of pathfinding in the client (`TheSecretWorldDX11.exe`), in our own words.

How to read it: a script checked the main calls and the numbers. Everything else comes from reading the decompiled code. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong.

## In short

- The client can find a way **from one place to another**. It uses this to put a mission marker at the right exit when the goal lies in another place.
- The client also has code for finding a way **on foot**, around walls. But the files of the game hold no data for it, and we found nothing that asks it for a way.
- So the client does not work out how monsters walk. Interpretation: the server does that, with data that players never got.

## From place to place

### The table of exits

The game has a table of all exits that lead from one place to another (`0xf25ac0`). Each entry says in which place the exit is, where it stands, and where it leads. The table lists 450 exits in 161 places.

### Working out the ways

When the table is loaded, the client works out the way between every two places once, and keeps the answers (`0xf25d30`):

1. If an exit leads straight from one place to the other, that is the way.
2. For all other pairs it searches for the way with the fewest changes of place (`0xf2c4c0`). Every exit costs the same, 1. How long the walk inside a place is does not count.
3. Of each way it keeps only the next place to go to. The places in between get their answers from the same search.

The search is the well-known A* method. A* can use a guess of the distance that is left. Here the guess is always 0, so it simply looks at the nearest places first (`0xf25670`).

### The marker on your map

The part of the client that handles the markers of the map asks this table (`0xe8d820`, class `MapWaypointHandler_c`):

- The goal is in the place where you are: the marker stands at the goal.
- The goal is in another place: the client looks up the next place on the way. Of all exits that lead there, it takes the one closest to you in a straight line (`0xf26560`), and the marker stands there.
- There is no way: no marker.

Interpretation: the goals here are those of your missions.

## On foot

### What the code can do

The code expects a place to be cut into boxes in which one can walk, called cells (`0x8abd00`). A cell has a number, two corners, and a list of the cells next to it, each with a cost. A cell lower than 1 is made 1 high.

- **Finding your cell:** the cells are sorted in a tree, by the two directions of the ground in turn (`0x8acc00`). If several cells lie above each other, the one that holds the point is taken.
- **Finding a way:** the same A* method, with the straight line between the middles of two cells as the guess (`0x8aba10`). It can handle up to 750,000 cells.
- **Changes in a place:** a place can have extra pieces with cells of their own, and each cell can be switched on or off (`0x8aa4a0`). Interpretation: this is for doors, bridges and other things that open and close a way.

### Why it does nothing here

- When a place is loaded, the client can also load its cells (`0x51e900`). They have a type of file of their own, number 1000051. **The files of the game hold not one file of this type**, while the types with the numbers around it are there.
- The search (`0xf2c4c0`) is called from one place in the client only: the table of exits above.
- We looked for code that asks the cells of a place for anything, and found none.

An old page for the developers has a link called "Fetch pathfinding data" (`0x1019c50`). Interpretation: they could get the cells from the server and look at them.

## Who moves the others

Other characters and monsters move as the server tells the client. The page about [movement](MOVEMENT.md) explains it. One kind of movement follows a line of points. The client does not work out these points with the search on this page.

## For anyone who builds a server

This part is our advice, not something we read in the client.

- The server has to find the ways of monsters by itself. The client gives no help and does not check them.
- The cells of the real server are not in the game files, so they have to be made new. The shapes for [the ground and the walls](COLLISION.md) are a good start: free tools can make cells from such shapes.
- The table of exits is in the client's files. A server can use it to know which places are connected.

## What we do not know

- If the real server used the same code and the same kind of cells.
- What the rest of an entry in a cell's list of neighbours means.
- How the client treats a goal for which the mission itself names a point in between.
