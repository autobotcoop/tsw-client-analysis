# Who does the work: threads and background jobs

A plain-English description of the threads of the client (`TheSecretWorldDX11.exe`), in our own words. A thread is a line of work inside a program; several threads can run at the same time.

How to read it: everything here comes from reading the decompiled code. **Interpretation** means our best explanation, which may be wrong. "Partly read" means that we did not follow the whole function. We did not run the game for this page.

## In short

- One **main thread** runs the game step by step. A second thread, the **render thread**, draws the picture.
- The main thread is at most one picture ahead of the render thread.
- Small jobs go to a **pool of helpers**, which is built on a library from Intel (Threading Building Blocks, version 3.0).
- Files, web requests, sound and network messages have threads of their own.
- A **watchdog** looks at the main thread. If it is stuck for more than about five minutes, the watchdog sends a report and can end the game.

## The threads

| Thread | Name in the code | What it does |
|---|---|---|
| main | Main Thread | the game step (`0x423690` runs `0x421170` again and again) |
| render | Cheetah - RenderThread | draws what the main thread ordered (`0xc152c0`) |
| two job masters | JobManager Master 1 and 2 | take jobs from a list and pass them to the helpers (`0x46bd00`, `0x46ad70`, partly read) |
| job helpers | JobManager Worker | do the small jobs (`0x46bb40`) |
| file sources | none seen | one thread each for the resource database, loose files, the download source and a local store (`0x93b170`, `0x939070`, `0x9327c0`, `0xf2d0c0`) |
| web requests | HTTP Manager | downloads over HTTP with the library curl (`0x92cdf0`, partly read) |
| network | Network | carries the messages from and to the servers (`0x8a3150`), with helper threads of the library Boost (`0x891e20`, `0x892ca0`, `0x8a0df0`) |
| sound | Sound Engine Update | steps in when nobody has updated the sound engine for half a second (`0x950960`) |
| watchdog | WatchDog | see below (`0x469300`) |
| light effects | amBX Update | for lamps and fans of the maker Philips, only if they are there (`0x828f70`) |
| reports | none seen | a thread that sends an error report, started when there is something to report (`0x467690`) |

The sound library FMOD starts further threads for mixing, streaming and file reading. The video library starts its own too. We did not list the threads of libraries that come as separate files, such as the browser and the physics.

## Main thread and render thread

The main thread normally does not draw. When game code wants something drawn or changed on the graphics side, the call is written down with its values in a list (class `DeferredCommandBuffer`; `0x4225f0`, `0xc210e0`, read).

At the end of a step (`0xc14c20`):

1. The main thread waits until the render thread has finished its last picture (`0xc145a0`).
2. It hands over the list and the settings of this step (`0xc149c0`, partly read).
3. It goes on with the next step while the render thread draws (`0xc151a0`).

So a slow graphics card holds up the game step, and a slow game step holds up drawing. [How a frame is drawn](DRAWING_A_FRAME.md) has the rest.

There is a second way of working without the list. Then a call is done at once instead of being written down. The code checks in many places that the caller is the right thread.

## The job manager

It is started once (`0x46bc10`) and has three places for a job (`0x46a9f0`, read):

| Where | What happens |
|---|---|
| the pool | any free helper does it |
| a master thread | the job waits in that master's list |
| the main thread | the job waits until the main thread takes it in its step (`0x46c1c0`) |

- **How many helpers:** the first master gets half as many as the library would use by default (`0x46bc10`). The library's own number normally follows the number of processor cores. Interpretation: on a computer with eight cores, four helpers load files.
- **The second master** is for jobs that must wait. A delayed job has a waiting time and can repeat itself (`0x46bef0`, `0x46bbc0`). At the start the client sets up one that repeats, with the number 30,000. Interpretation: every 30 seconds.
- **Time limit on the main thread:** it takes finished work from its list until a few milliseconds are used up, five unless told otherwise (`0x46c1c0`). At least one job is always done.

We saw these users of the pool: file sources (`0x949470`), tiles of the terrain (`0xbd7a60`), loading the shaders, the small programs of the graphics card (`0xd73740`), and several places in the graphics engine.

## Files

A file source does not read when it is asked. It puts the request in a list, and its thread takes the requests from there (`0x949470`, partly read). Finished files go back to the main thread, which hands them out in its step (`0x920640`). [How the world loads](WORLD_LOADING.md) has the details.

There is also a way to load a file and wait for it. The code times this and notes it when the main thread had to wait (`0x920db0`, partly read).

## How data is kept safe

- **Locks** (critical sections of Windows) guard shared lists and tables.
- **Queues without a lock** from the Intel library carry jobs, file requests and network messages between threads.
- **Counters** of shared objects are changed in one indivisible step.
- **Notes per thread:** the [signals](EVENTS.md) keep their notes per thread, but their lists have no lock.

## When something hangs

The main thread reports to the watchdog at the start of every step (`0x469530`). The watchdog looks every five seconds (`0x469300`, `0x4695a0`, read):

| No report from the main thread for | What happens |
|---|---|
| more than 30 seconds, about | a warning in the log, not more often than every 30 seconds |
| more than 300 seconds | an alarm: a report with the state of the thread is made and sent (`0x4697e0`, `0x469a10`, partly read) |

After the alarm the watchdog either ends the program or stops watching. Which one depends on whether the report could be made (partly read).

The watchdog does not count while a debugger is attached. It also does not count when it got no turn itself for more than ten seconds, because then the whole computer was busy.

There is a second, hidden helper for developers (`0x422e90`, read). Switched on by a command, it looks ten times per second for a sign of life, and stops the program inside the debugger if not.

## Processors

Main and render thread can each be given a preferred processor core (`0x420830`, `0xc19580`, partly read). On AMD processors the client ties the thread that starts the graphics to the first core (`0xc25c50`, read). Interpretation: this was a cure for clocks that ran differently on each core of older AMD processors.

## For anyone who builds a server

This is our advice, not something found in the client.

- Messages arrive on another thread than the one that uses them. Do not expect an effect before the next game step of the client.
- A client that loads or draws slowly also answers slowly. Give it time before you drop it.

## What we do not know

- Who starts each thread of the libraries that come as separate files.
- How the second master shares its waiting time between delayed jobs.
- What the second way of working without the list is used for.
