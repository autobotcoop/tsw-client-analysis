# How making a character works

A plain-English description of the character creator, the barber and the plastic surgeon in the client (`TheSecretWorldDX11.exe`), in our own words. It is a first version.

How to read it: **Read** means the decompiled code and the machine instructions of the function were read in full. **Partly read** means only the part in question was read, or only the decompiled code. **Interpretation** means our best explanation, which may be wrong. The short form of the read facts is in [`BEHAVIOR_NOTES.tsv`](../BEHAVIOR_NOTES.tsv).

## One tool for three jobs

The same code is used for making a new character, for the barber, and for the plastic surgeon. A number tells the window which of the three it is.

## The choices

The client keeps a small record of your choices. **There is one record for each sex.** So if you switch to the other one and back, your first choices are still there.

| Place | Choice | Function, all read |
|---|---|---|
| 0 | head | `0xa4f490` |
| 1 | hair style | `0xa4f600` |
| 2 | eyebrows | `0xa4f710` |
| 3 | beard | `0xa4f7b0` |
| 4 | make-up | `0xa4f860` |
| 5 | colour of the make-up | `0xa4f960` |
| 6 | skin colour | `0xa4fa70` |
| 7 | colour of beard and eyebrows | `0xa4fb90` |
| 8 | hair colour | `0xa4fd40` |
| 9 | eye colour | `0xa4fee0` |
| 10 to 13 | eyes, nose, lips, jaw | `0xa501c0` |
| 14 | size of the body | `0xa50d80` |

Every one of these functions works in the same way: if the choice is the same as before, nothing happens. Otherwise the client stores it, changes the character on the screen, and tells the window. Two have a small extra:

- A head is only taken if it is on the list.
- New make-up starts with its first colour again.

## What there is to choose from

The lists come from the game's data, one set for each sex: heads (`0xa4f440`), eyebrows (`0xa4f6b0`), beards (`0xa4f760`), make-up (`0xa4f800`), clothes for each part of the body (`0xa50940`), and the smallest and largest size (`0xa50df0` and `0xa50e40`), all read.

"No make-up" is not on the list in the data. The client adds one to the number for it.

**The eyebrows are a nice detail.** The data holds one picture for each pair of eyebrows and beard. So the client divides the number of pictures by the number of beards to find out how many eyebrows there are (`0xa4f6b0`, read). Interpretation: both are painted on the face in one picture.

## Faces that can be bent

The face also has sliders. They have names, and each one holds a number (`0xa50840` and `0xa508b0`, read). They bend the shape of the head instead of swapping a part of it.

## A random face

The button for a random face does not mix parts at random. It takes one of the finished faces that the designers made. If it gets the same one as before, it tries again. It draws at most five times in total, so the same face can still come up twice in a row (`0xa501f0`, partly read).

## A random name

The client asks the server for a name that fits the sex (`0xa4e100`, partly read). The window says which name it wants, the first, the middle or the last one, but the code does not look at that.

## At the end

The client sends all choices together as one record. The barber and the surgeon send the same kind of record, and say with what you pay.

## For anyone who builds a server

This part is our advice, not something we read in the client. The general rules are on the page about [trading](TRADING.md).

**What the client expects:**

- The choices are places on lists in the game's data. So the server needs the same data.
- The server makes up the random names.

**What the server should check:**

- Every choice is on the list for that sex, and the size is between the smallest and the largest.
- The sliders are within their limits. Otherwise other players see broken faces.
- The name has allowed letters and a sensible length, and is still free.
- The starting clothes are on the list, so that nobody starts with something special.
- For the barber and the surgeon, paying and changing is one step.

## Still open

- The limits of the sliders.

How clothes get onto the body, and how other characters are loaded and drawn, is on the page about [characters on screen](CHARACTERS_ON_SCREEN.md).

The links from the interface to these functions are in [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md).
