# How one part of the client tells the others that something happened

A plain-English description of the signals, named values and timers of the client (`TheSecretWorldDX11.exe`), in our own words.

How to read it: everything here comes from reading the decompiled code and the interface scripts. **Interpretation** means our best explanation, which may be wrong. We did not run the game for this page.

## In short

- A **signal** is a list of listeners. When something happens, the client calls them one after another, at once.
- A **named value** is a setting with a name, such as `TabTargetRange`. Whoever watches it is told when it really changes.
- A **timer** is a signal that is sent after some time. Timers are looked at once per step of the game.
- The interface scripts have signals of their own, and the client passes its signals on to them.

## Signals

**Signing up.** A listener is a small object with a function in it. It is put at the front of the list (`0x618e50`, `0xa84d90`, read), so the newest listener is called first. Some places check first that the same listener is not in the list yet.

**Sending.** The sender goes through the list and calls each listener (`0x5edd00`, `0x53f980`, read). There is no queue in between: when the sender goes on, all listeners are done. A listener can take fewer details than the signal has; the rest is left out.

**Signing off.** The listener is taken out of the list (`0x94ee10`, read). Listeners can belong to an object that signs them off when it goes away (class `SignalTarget`).

**Changes while sending.** A listener may sign itself or others off, or even destroy the signal, while it is being called. For this, each thread keeps a note of every signal it is just sending and of who is next. Signing off corrects these notes (`0x94ee10`), and destroying a signal ends the sending (`0x94eca0`, read).

**Threads.** The notes are kept per thread, but the lists have no lock. Interpretation: each signal is meant for one thread.

## Where signals live

| Place | Examples |
|---|---|
| in the object they are about | a character has a set of them (`0x5e3c10`, `0x6452c0`) |
| in one global object | dozens of signals about the game as a whole (`GlobalSignals.cpp`) |
| in the numbers of a character | a signal for one number, such as health (`0x42c1b0`, partly read) |

## Named values

Settings and many states of the interface are named values (class `DistributedValue_c`). They all are in one table, sorted by name.

When someone sets a value (`0x980150`, partly read):

1. If the value has a lower or an upper limit, the new value is brought inside.
2. If it is the same as before, nothing more happens.
3. Otherwise it is stored, and everyone who watches this name is told at once.
4. Then those who watch all names are told.

The scripts use the same table. So a script can change a setting, and the client's own code hears of it, and the other way round. That is how the options menu works without knowing who uses a setting.

## Timers

- A timer gets a time in millionths of a second and a mark for "once" (`0x97d450`, read). Without the mark it repeats.
- The waiting timers are sorted by their time. Once per step (`0x421170`) the client sends all that are due (`0x97d610`, partly read). So a timer is never more exact than one step.
- There are also timers without a time. They are sent in every step.
- If the client was stopped for a while, repeating timers do not simply send everything they missed. We did not read the exact rule.
- Timers belong to one thread. The code reports an error if another thread uses them (`0x97d300`, read).

## The interface scripts

The scripts have a class `Signal` with `Connect`, `Disconnect` and `Emit`. It works like the one in the client, with some differences:

| | Client | Scripts |
|---|---|---|
| Order | newest first | oldest first, but its description says not to rely on it |
| When the listener goes away | its owner signs it off | happens by itself, the script only holds a weak link |
| Signing off while sending | protected | not protected: the next listener is skipped |

For each part of the interface the client has an object that listens to its signals and holds the script signals under their names. Waypoints are an example (`0xf89b90`, `0xf899e0`, partly read). More than a hundred names of script signals stand in the program.

## Signals of the game rules

`SignalHolder_t` has a similar name, but is something else (`0x699080`, partly read). Here a character collects signals from others in a list, together with the sender. Interpretation: they belong to the rules for abilities and are worked on later.

## An example: losing your target

Your targets listen to three things of the character or object that you target (`0x615f90`, `0x6161d0`):

- It fades out. This is sent for an order of the server (`n3ToClientFadeIIR_t`, `0x537be0`, `0x525850`) and for a chest that fades away in 3 seconds (`0x601310`). The target is cleared.
- Its number `0x41a` changes. The client then checks whether it still can be your enemy, and clears it if not (`0x615cf0`). Interpretation: the number says which side it is on.
- One more signal, which also clears the target. We did not find who sends it.

## For anyone who builds a server

This part is our advice, not something we read in the client.

- Signals stay inside the client. The server only sends its messages, and the client makes signals of them.
- Listeners are called at once, so the order of your messages matters. Send what others depend on first.

## What we do not know

- What most of the global signals are about.
- The exact rule for repeating timers after a stop.
- When the signals of the game rules are worked on.
- Who sends the third signal that clears a target.
