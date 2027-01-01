# How the client finds the ground and the walls

A plain-English description of how the client (`TheSecretWorldDX11.exe`) knows where you can stand, what stops you, and what blocks a view, in our own words.

How to read it: a script checked the main calls and the numbers. Everything else comes from reading the decompiled code. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong. Lengths are in the units of the game world.

## In short

- Every place has a second, simpler world made only of shapes. You never see it. The physics library PhysX holds it.
- Your own client moves you through this world in many tiny pieces and checks each one: up, sideways, down.
- The same world answers other questions: what lies under your foot, where the water is, who can see whom, how far back the camera can go.

## The world of shapes

It is loaded together with the place (`0x51b690`), from two kinds of game file:

1. a list of materials,
2. the shapes: walls and objects made of triangles, ground made of heights, and some bodies that can move (`0x8b9cd0`).

The shapes can come in a compact form or in a text form. The client tries the compact one first. If there is neither, it writes into its log that the collision was not loaded.

**Kinds of things.** Each question to this world says which kind of thing it is looking for:

| Kind | Used for |
|---|---|
| 1 | the ground and the walls, for moving |
| 2 | the surface of water |
| 4 | what dampens sound |
| 8 | what blocks the view to a target |
| 0x10 | another view test, also used when the client looks for the possible actions of a character |
| 0x20 | a test that the interface scripts can ask for |
| 0x40 | what stops the camera |
| 0x80 | not known yet; most shapes of the places have it |
| 0x200, 0x400 | used for the bodies of characters and by the effects library (APEX); nearly half of the shapes of the places have both |

So a thing can stop the camera but not you, or the other way round. Which thing has which kind is set in the game files, see the next section.

## What the files hold

A script read the files of all 464 places that have them (types 1000005 to 1000007). They are saved scenes of PhysX 3. Each shape carries one number, the sum of its kinds.

Counted in the compact form, which the client tries first: **897,237 shapes** in 453 places. In the other 11 the script found none.

| Shapes that | Number |
|---|---|
| stop you (kind 1) | 894,999 |
| are the surface of water (2) | 663 |
| stop you, but do not dampen sound (1 without 4) | 279,866 |
| stop you, but do not block the view to a target (1 without 8) | 3,611 |
| block the view to a target, but not you (8 without 1) | 178 |
| stop you, but not the camera (1 without 0x40) | 3,623 |
| stop the camera, but not you (0x40 without 1) | 684 |

Most of those that stop the camera but not you are water.

The text form exists for 257 places. It also holds the names of many things, so it shows what has which kind:

- **Walls, cliffs and most objects** have all the kinds from 1 to 0x40 except water.
- **Many trees and fences, and small things** such as tyres, hubcaps and pumpkins stop you, but do not dampen sound.
- **Things named as shields**, probably of boss fights, block the view to a target, but not you.
- **A few helpers nobody sees** have, besides 0x80, only what they need: one that stops movement, and layers of ruined buildings that dampen sound.

The two forms often differ, and the text form looks like the older one: of 216 places that could be compared, only 2 hold exactly the same numbers. Another 33 differ only by the kind 0x80. So for what the game does, the compact form counts.

## How you are moved

The client does not use your visible body. It uses a simple upright shape, round at both ends, about 2 units high (`0x8059e0`). It starts 0.5 above your feet. The gap is what lets you walk up small steps.

A move goes like this (`0x805df0`):

1. The way is cut into pieces. A piece is 0.35 times the radius of the body, and never more than 0.5. The radius starts at 0.5, which gives pieces of 0.175.
2. For each piece the shape is pushed up, then sideways, then down.
3. If it hits something, the client works out what is left of the way: under a roof, along a wall, or on a slope.
4. This goes on until the way is used up, or after 25 rounds.

If you get stuck, two more numbers decide when the client gives up (3 and 10). How exactly was only partly read. The three numbers are start values, and the game data can replace them (`pxcMaximumLoopCount` and its neighbours).

### The limits

| What | Start value |
|---|---|
| ground steeper than this makes you slide or fall | 45 degrees |
| highest step you can walk up | 0.5 |
| ground closer than this under you still holds you | 0.5 |
| you walk almost straight into a wall | up to 10 degrees off: you stop |
| you hit it at a small angle | 10 to 35 degrees off: you slide along it, but slower |
| you hit it at a larger angle | you slide along it |

### Falling

If there is no ground within reach, you change to falling. This works when you walk, or are knocked back. It does not work when you climb, fly, swim, dive or are dead: these kinds of movement say no (`0x808080`).

While you fall, your speed grows by 30 each second, and it is never more than 50.

### Climbing

In a climbing area the client does not push the shape around. It uses the box and the flat side of that area (`0x8055a0`).

### Other characters

Interpretation: characters do not block each other in the client. A character has a body of its own in the world of shapes, but of another kind (`0x80f680`), and the code that moves you only asks for kind 1.

## Being put on the ground

Sometimes a character must simply stand on the ground, for example when it is placed somewhere (`0x808180`). The client looks down from 2 units above the place. If it finds nothing, it starts a little higher, in steps of 0.5, up to almost 5. If there is still nothing, it writes "Failed to intersect ground" into its log and leaves the character where it is.

## Water

The surface of the water is a shape too. The client looks for it straight above and below you, up to 5000 units away (`0x8b4e00`). The depth decides if you walk, swim or dive, and which sound your steps make:

| Depth | Sound of a step |
|---|---|
| almost none | that of the ground |
| shallow | shallow water |
| more than 0.4 | deep water |
| more than 0.7 | very deep water |

## What a material does

Every shape has a material. It says two things: which of 30 kinds of step sound you hear, and how much it dampens sound, in 7 grades. For a sound, the client looks at everything between the source and you, and each thing takes something away (`0x82f030`).

## Who can see whom

To test the view between two characters, the client draws up to five straight lines: at the height of the head, near the feet, and in the middle, there also a little to each side (`0x80a810`). **One free line is enough.** Two characters in different places never see each other.

## The camera

The client pushes a small ball from your character to the place where the camera should be (`0x4d9600`). If it hits something, the camera stops just before it. This is why the camera comes closer when you stand with your back to a wall. Another step keeps the camera out of the surface of the water.

## For anyone who builds a server

This part is our advice, not something we read in the client.

- The client alone works out where walls and ground stop you. A changed client can ignore them. So a server that wants to stop this needs the same shapes.
- It does not have to repeat every tiny piece. One test with the same upright shape along the way already finds most walls that somebody walked through.
- Allow for steps of 0.5 and slopes of 45 degrees, or honest players will be put back.
- The test for a target needs the same five lines. With only one, abilities would fail that the client allows.

## What we do not know

- What the kind 0x80 is for, and why so many shapes of the places have the kinds 0x200 and 0x400.
- Who sets the radius of a body, and which values it has.
- How doors and other moving things change the world of shapes. In part: a moving thing can have a body of its own, which the game moves, see [The physics step](PHYSICS_STEP.md).
- What exactly happens when you are stuck.
- Which values the game data gives to the settings above.
