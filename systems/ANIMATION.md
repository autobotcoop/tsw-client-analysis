# How characters move their bodies: animation

A plain-English description of how the client (`TheSecretWorldDX11.exe`) chooses the animations of a character, mixes them, and moves its lips and head, in our own words.

How to read it: everything here comes from reading the decompiled code. Most of the functions are **partly read**. **Interpretation** means our best explanation, which may be wrong. We did not run the game for this page.

## In short

- An **animation** is a list of bone positions over time. The game data gives each one a name and rules for when it fits.
- A character always has a **base** animation, such as standing or running. **Actions**, such as a blow, are played as well. **Additive** animations add a little on top, such as a turned head.
- When the base changes, the new one fades in while the old one fades out, normally in 0.3 seconds.
- Lips move by twelve mouth shapes. Their strength is stored inside the sound file of the voice.
- We found no simulation of cloth or hair.

## What the game data says about an animation

Every kind of body has a list of animations; several bodies can share one. The client reads it from an XML text (`0x8d9410`, `0x903c20`, `0x90dff0`). How to get from a body to its list and its skeleton is on the page [Skeletons](SKELETONS.md). The names below are those of the file:

| Field | What it is for |
|---|---|
| `duration`, `start`, `playbackwards`, `speedscale` | length, start, direction and speed |
| `movementdistance` | how far the character gets in one round of the animation |
| `movementminspeed`, `movementmaxspeed` | for which speeds of the character it fits |
| `luacondition` | a small script that must agree |
| `blendinduration`, `blendoutduration` | times for fading in and out |
| `syncgroup`, `invertedsyncgroup` | which animations keep in step with each other |
| `basemask` | how strongly each bone follows the base (interpretation) |
| `additive`, `channel` | if it is added on top, and in which channel; without a channel it is channel 0 |
| `loop` | if it starts again at its end; if the field is missing, the client takes it as yes |
| `keyframe` | named moments, see below |

One name can stand for several animations. An entry can also have a `random` number, a random speed, or a random place to start. So a group of monsters does not move in perfect step.

## How one is chosen

1. The [state of the character](CHARACTER_STATES.md), for example its way of moving or fighting, leads to the **name** of a base animation (`0x53b9f0`). If there is none, the client takes a fallback.
2. The client collects everything in the data with this name (`0x904900`).
3. It drops what does not fit: the character is too slow or too fast for it, or the small script says no (`0x8de230`).
4. If several entries with a random number are left, it draws lots. A larger number wins more often (`0x8de3e0`).

An entry can also be made for the step **from** one animation **to** another. Interpretation: for example, sitting down stands between standing and sitting.

An animation can ask to be checked again while it plays (`reevaluatewhenplaying`, `0x8dd670`). Interpretation: this is how walking turns into running when the speed grows.

## How the base changes

All of this is in `0x8da780` and `0x8dcb30`:

- The new animation starts with no strength and grows. The old ones get what is left, so that the sum stays 1. When an old one has almost no strength, it is removed.
- The time for this is the shortest one that the animations ask for. If none asks, it is 0.3 seconds.
- **Keeping in step.** If the old and the new one are in the same sync group, the new one starts at the same point of the step. With an inverted group it starts at the mirrored point. Their speeds are brought together as well (`0x8da590`).

**Feet that do not slide.** If the data says how far an animation carries the character, the client plays it faster or slower to fit the real speed. It never plays it faster than 1.33 times. Interpretation: beyond that, the feet slide.

## Actions

An action is played once, held at its end, or repeated (`0x8dbb20`, `0x8dd740`).

- It fades in and out by itself, normally in 0.3 seconds. It can also start softly or end softly.
- Of the additive actions, only one can use a channel at a time. A second one in the same channel is **not played**.
- Two keyframes, `bonemask_start` and `bonemask_end`, mark the part in which an action has a different hold on the body. Interpretation: so the legs can go on running while the arms strike.

## An example: the smile that adds up

A player on Discord noticed that `/smile` can be used many times in a row, and that each smile bends the face a little more. The files and the code fit this. We did not try it in the game.

**In the files.** The smile is an additive animation of 6.44 seconds. Two settings of `/smile` are unusual:

- Its action has `animationtype="1"`. The other facial smiles have 2. Of all emotes with an additive animation, only this one has a type other than 2.
- Its animation has no `loop` field, so the client repeats it. The other facial smiles say `loop="no"`.

**In the code** (all partly read, not laid out yet):

- Interpretation: type 2 is played as an action, and type 1 as a base animation (`0x60b130`). We did not follow the setting all the way to this choice.
- When a new base animation starts, the old ones lose as much strength as the new ones gain. But additive animations do not count in this sum (`0x8dcb30`). So a new smile takes nothing away from the old animations.
- This way the character goes on standing under the smile. But an earlier smile also stays, with its full strength, and the new one comes on top.
- A smile that is played as an action cannot add up like this. The client does not play a second one in the same channel (`0x8dbb20`).

Interpretation: the next normal base animation, such as running, fades out all smiles together.

**What we do not know:** if the character goes back to its normal base animation by itself after some time, and if other players see the same face.
## Keyframes: things that happen at a moment

A keyframe is a name and a time inside an animation. When the animation passes it, the client tells every part that listens, for example the sound.

The most important one is `Impact`: the moment when a blow lands (`0x687490`). The client waits for it before it shows the hit. If the result has not come from the server by then, the client writes "server lag!" into its log (`0x9d9910`).

## From animations to bones

For every frame the client works out the skeleton in this order (`0xcbb080`):

1. It adds up all normal animations, each with its strength. Each bone can follow an animation more or less, by a mask (`0xcbba50`).
2. It divides by the sum of the strengths. A bone that nothing moves gets its resting place.
3. It puts the additive animations on top.
4. It works out where each bone is in the end, starting from the bone it hangs on (`0xcbb650`).

Characters far away get less: fewer bones, and only the strongest animation. The distances are on the page [What is drawn](WHAT_IS_DRAWN.md).

## The head: looking at something

Turning towards a target is not calculated bone by bone. The game has additive animations for it, and the client picks the **point in time** that shows the right angle (`0x64beb0`, `0x64b520`). The middle, 0.5, is straight ahead. If the target is more than 80 degrees to the side or above, the head goes back to the middle.

The server can send an order to look at something (`LookAtIIR_t`, `0x63bf60`).

## The lips

1. The sound file of a voice begins with a block of its own, marked `LIP` (`0x975520`).
2. While the voice plays, the client asks the sound for twelve strengths between 0 and 1 (`0x823cf0`).
3. Each belongs to an additive animation of one mouth shape. Their names list the sounds they stand for, such as `lip_f-v` or `lip_m-b-p-x`. The client sets their strengths and fades them in 0.05 seconds (`0x824790`).

When the strengths together are too small, the closed mouth gets the rest (interpretation). At the end of the voice all are set back to 0.

So a new voice file without this block has no lip movement of its own.

### What the block looks like

We read the code (`0x975520` and `0x971b50`, partly read) and then checked it on all 34,419 voices. Every one of them fits, without an exception.

| Part | Size | What it is |
| --- | --- | --- |
| mark | 4 bytes | the letters `LIP` and a space |
| length | 4 bytes | how many bytes of steps follow |
| steps | 4 bytes each | the mouth, 20 times a second |
| sound | the rest | an ordinary Ogg Vorbis file |

Each step is one number of 32 bits, with the lowest byte first. It holds up to three mouth shapes, each in 10 bits, starting at the lowest bit. The two highest bits are always 0.

- The lower 4 bits say which shape, from 0 to 11.
- The upper 6 bits say how strong it is, in steps of 1/32. The strengths of one step add up to 31, 32 or 33, so to about 1.

| Number | Shape | Share of all strength |
| --- | --- | --- |
| 0 | `lip_m-b-p-x` (closed mouth) | 46.0% |
| 1 | `lip_aa-ao-ow` | 5.6% |
| 2 | `lip_aw` | 2.1% |
| 3 | `lip_f-v` | 0.6% |
| 4 | `lip_ih-ae-ah-ey-ay-h` | 13.4% |
| 5 | `lip_iy-eh-y` | 8.7% |
| 6 | `lip_l-el` | 5.2% |
| 7 | `lip_m-b-p-x` (the same again) | 2.8% |
| 8 | `lip_n-ng-ch-j-dh-d-g-t-k-z-zh-th-s-sh` | 10.7% |
| 9 | `lip_r-er` | 1.3% |
| 10 | `lip_uw-uh-oy` | 2.8% |
| 11 | `lip_w` | 0.6% |

So there are twelve numbers but only eleven different shapes. Interpretation: 0 is the mouth at rest, and 7 is the closed mouth of a spoken M, B or P.

The client does not use one step alone. It takes the average of two or three steps, from the moment that is playing to a little under a tenth of a second ahead. That makes the movement smooth.

The lip data is tiny: 80 bytes for a second of speech, 25 MB for all 85 hours of voices.

## Cloth and hair

We found nothing that calculates moving cloth or hair:

- NVIDIA's library for clothes (APEX Clothing) does not come with the game, and its name does not stand in the program. Of APEX, only the parts for particles are there.
- PhysX could calculate cloth. The code that loads the world of shapes knows the name `PxCloth`, but does nothing with it (`0x8ba310`).

Interpretation: coats and long hair move because they have bones, and the animations move these bones.

What the code calls "clothing" is something else: it puts together the pieces of clothes that a character wears. See [Characters on screen](CHARACTERS_ON_SCREEN.md).

## For anyone who builds a server

This part is our advice, not something we read in the client.

- Send the state of a character and its speed. The client finds the fitting animation by itself.
- Send the result of a blow before the moment of its `Impact`. Otherwise the player sees a blow without a result.

## What we do not know

- Which state leads to which name. That is in the game data.
- How the action and the base share the bones in detail (`0x8cef40`, partly read).
- How a face shows feelings, and how the shape of a face is changed.
- What the extra change of single bones is for that the client makes after step 3 (`0xcbd680`).
