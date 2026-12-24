# What the client draws, and in how much detail

A plain-English description of how the client (`TheSecretWorldDX11.exe`) decides which things to draw and how finely, in our own words.

How to read it: every rule below stands in the code. A script checked the comparisons, the numbers and which setting feeds which rule. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong. Distances are in the game's own unit, which we take to be metres (interpretation).

## In short

A solid object is drawn only if it passes two tests:

1. **Is it big enough on the screen?** Small things far away are switched off.
2. **Can the camera see it?** Things outside the view, or hidden behind something else, are left out.

If it passes, its size on the screen also decides which version of the model is used: the fine one or a simpler one. Characters, particles and marks on surfaces have distance limits of their own.

## Test 1: size and distance

This runs before anything is drawn, once per frame (`0xd4ebb0`). To save time it looks at no more than 5,000 objects per frame and goes on with the next ones in the next frame.

For each object the client works out how large it would look on the screen (`0xd4ea60`): its radius, divided by its distance, scaled to the height of the window. Then it applies these rules in this order (`0xd4e890`):

| | Rule | Result |
|---|---|---|
| 1 | Smaller than the *small size* and farther than the *small distance* | not drawn |
| 2 | Smaller than the *far size* and farther than the *far distance* | not drawn |
| 3 | Nearer than the *finest-model distance* | the finest model |
| 4 | Otherwise | the size is compared with a list of numbers that belongs to the model; the smaller it looks, the simpler the version |

Three more facts:

- **Quality.** The size is first multiplied by a quality number. Below 1.0, objects count as smaller than they are, so they get simpler and disappear earlier. Trees have their own quality number.
- **Zooming in does not help.** The size is always worked out for a view of 60 degrees, whatever the camera really uses.
- **No sudden jump.** When an object changes its version, the old and the new one exist side by side for a short time while a counter runs from 0 to 1. Interpretation: one fades into the other in about a second.

The surroundings can also make far objects count as smaller (`0xd3a940`). Interpretation: in thick mist you would not see them anyway.

An object that fails is switched off in the Umbra library too (`0xc907a0`, `0xd596d0`), so test 2 never looks at it.

## Test 2: what the camera can see

This is the work of **Umbra**, a bought library. The client asks it once per frame for the main view (`0xd83d20`, `VisibilitySystem.cpp`), and again for other views such as shadows and reflections.

1. The world is divided into **cells**, joined by openings. The client first finds the cell the camera is in (`0xc154b0`, `CheetahRoom.cpp`). Interpretation: the cells are rooms, and you see another room only through its opening.
2. Umbra walks through the world and tells the client step by step what it found (`0xd56a60`, `Umbra15Wrapper.cpp`).
3. If Umbra is not sure, it asks the **graphics card**: the client draws a simple box in place of the object, and the card reports whether any point of the box would be seen (`0xd55aa0`).
4. If the card does not answer within half a second, the client counts the object as visible. A mistake then costs time, but nothing goes missing.

What is found goes into the depth drawing and into the list of visible objects; see [Drawing a frame](DRAWING_A_FRAME.md).

## Things with their own distance

| Thing | Rule | Where |
|---|---|---|
| Characters | Every 2 seconds each one is compared with the character distance. Farther away, it is reported as "not visible" to the rest of the program | `0x71e450` |
| Particles (smoke, sparks) | They fade out over the last 10 units after the particle distance; then they are not drawn. Some effects are marked as exempt | `0xc78750`, `0xc7b030` |
| Marks on surfaces | Not drawn beyond the mark distance, plus 5 units | `0xd87bb0` |
| Bones and animation of characters | Simpler beyond two distances | [Characters on screen](CHARACTERS_ON_SCREEN.md) |

## The "view distance" setting is mostly fog

The setting `RenderSetting_ViewDistance` looks like a cut-off, but it is not one at normal values. The client takes the smaller of this setting and the limit of the map (`0xc1a070`). Then:

- If the setting is smaller than the limit of the map, or if the camera is under water, it adds a second stretch of **fog** that starts at 40% of this distance and is complete at the end of it (`0xc1a110`, `0xc19880`; that this is fog is an interpretation).
- The camera itself sees 10,000 units far as soon as the distance is 200 or more (`0xc18970`). The lowest slider position gives 300. The map's own limit can still make it smaller.
- Under water the distance is never more than 100.

## What the sliders do

Each slider in the options has five positions. The file `PrefsMap.xml` says what each position means. The ready-made choices Low, Medium, High and Ultra are positions 2 to 5 (`MainPrefs.xml`); position 1 is lower than Low.

| Slider | Setting | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| View distance | View distance | 300 | 500 | 500 | 1500 | 2000 |
| | Character distance | 40 | 60 | 100 | 150 | 200 |
| | Particle distance | 40 | 60 | 100 | 150 | 200 |
| | Mark distance | 20 | 40 | 100 | 150 | 200 |
| World detail | Small size | 20 | 20 | 15 | 10 | 10 |
| | Small distance | 20 | 30 | 40 | 50 | 50 |
| | Far size | 150 | 100 | 100 | 50 | 50 |
| | Far distance | 75 | 100 | 125 | 150 | 200 |
| | Finest-model distance | 10 | 20 | 30 | 40 | 50 |
| | Quality | 0.4 | 0.6 | 0.8 | 1.0 | 1.0 |
| | Fewer bones beyond | 10 | 15 | 20 | 30 | 30 |
| | Simpler animation beyond | 10 | 15 | 20 | 30 | 30 |

Two settings are stored but never read, so changing them does nothing: `RenderSetting_LODLevel` and `RenderSetting_LODRange2`. The view distance slider still sets the second one.

## For a modern version of the client

These limits were chosen for computers of 2012. Raising the numbers above is the simplest way to a richer picture, because the rules themselves need no change. The cost in speed was not measured.

## What we do not know

- The ground, the grass and the water have rules of their own; see [Ground, grass and water](GROUND_GRASS_WATER.md).
- Where the numbers in rule 4 come from. They belong to the model; we did not follow them to the file.
- What each part of the program does when a character is reported as "not visible".
- Whether models are **loaded** or dropped by distance. What we know about loading, also of pictures, is on the page [Entering and loading the world](WORLD_LOADING.md).
- How Umbra works inside.
