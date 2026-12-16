# Building a server: where to start

This page puts together the advice for server builders from all the other pages. It is for people who want to write a server that the client (`TheSecretWorldDX11.exe`) can talk to.

Please read it with two things in mind:

- **This is our advice.** What we know comes from reading the client. We have not seen the real server, and we do not know how it does things.
- **We have not built a server.** The order below makes sense to us, but nobody has tried it yet.

## A good order to build things

Each step gives you something you can see, and the next step needs it.

| Step | What you can see when it works | Read this |
|---|---|---|
| 1. The connection and the login | the list of characters | [`LOGIN_FLOW.md`](../protocol/LOGIN_FLOW.md), [`PROTOCOL.md`](../protocol/PROTOCOL.md) |
| 2. Making a character | a new character on the list | [Making a character](CHARACTER_LOOKS.md) |
| 3. Entering the world | your character stands in a place, and the loading screen goes away | [Entering and loading the world](WORLD_LOADING.md) |
| 4. Walking around | you stay where you walked to | [Movement](MOVEMENT.md) |
| 5. A second player | two players see each other walk | [Characters on screen](CHARACTERS_ON_SCREEN.md) |
| 6. Chat | they can talk | [Chat and friends](CHAT_AND_FRIENDS.md) |
| 7. Items | an item can be moved and worn | [Inventory](INVENTORY.md) |
| 8. Talking to characters in the world | a conversation opens | [Conversations](CONVERSATIONS.md), [Scripts](SCRIPTS.md) |
| 9. Fighting, dying and coming back | a monster can be beaten, and so can you | [Combat](COMBAT.md), [Death and fast travel](DEATH_AND_TRAVEL.md) |
| 10. Missions | a mission can be started and finished | [Missions](MISSIONS.md), [Cutscenes](SOUND_CAMERA_CUTSCENES.md) |
| 11. Getting stronger | points can be spent | [Character growth](CHARACTER_GROWTH.md), [Crafting](CRAFTING.md), [Lore and achievements](LORE_AND_ACHIEVEMENTS.md) |
| 12. Playing together | teams, trading, cabals and PvP | [Teams and cabals](TEAMS_AND_CABALS.md), [Trading](TRADING.md), [PvP](PVP.md) |

The [item shop](ITEM_SHOP.md) can wait, or stay away altogether. The server can send an empty list.

## If something does not work

- **The game hangs at the end of loading.** The client says "I am ready" and then waits for the same message back. Without it, loading never ends. See [loading the world](WORLD_LOADING.md).
- **A window stays empty.** Look for the message that fills it. The window itself is seldom the problem. See [the interface](INTERFACE.md).
- **A character is missing or incomplete.** One of the numbers for its looks may not exist in the client's data. See [characters on screen](CHARACTERS_ON_SCREEN.md).
- **An item jumps back or is in two places.** The client moves some items before the server answers, so it must be told when the answer is no. See [inventory](INVENTORY.md).
- **You want to move a player, and nothing happens.** Sending back a movement message does nothing. There are four other ways. See [movement](MOVEMENT.md).

## Six rules that hold everywhere

**1. Never trust the client.** Anyone can change it. When the client checks something, that is only to save the player a wait. The server must check it again.

**2. The client asks, the server decides.** "I want to use this" is a good message. "I have reached the goal" or "I won" is not. Where the client does say something about itself, such as its position, check if it can be true.

**3. Do things that belong together in one step.** Paying and getting, taking and giving: either everything happens or nothing does. First check that there is room for the result. This holds for trades, crafting, refunds, the barber and the item shop.

**4. Everything counts once.** A reward, an answer, an invitation, a vote: remember that it was used. Messages can arrive twice, by accident or on purpose.

**5. An answer needs a question.** Accept an answer only if you asked, the question is still open, and the answer was one of the choices.

**6. Do not wait for ever.** Cutscenes, loading and questions end with a message from the client. That message may never come, so set a time limit.

## What to have ready

- **The same game data as the client.** Prices, requirements, missions, scripts and looks are known by number on both sides. If the two copies differ, the client offers things that the server refuses.
- **One clock.** Buffs, cooldowns and matches use the server's time. The client corrects for the delay.
- **A log.** With it you can find mistakes and undo them.

## The most important checks

These are the ones where a mistake hurts other players most. Each page has the full list.

| System | Check above all |
|---|---|
| [Trading](TRADING.md) | The items and the money still belong to the player at the moment they change hands. |
| [Inventory](INVENTORY.md) | The item really lies at the place that the request names. |
| [Crafting](CRAFTING.md) | What is in the window now, and not what was there for the preview. |
| [Combat](COMBAT.md) | Cooldowns, range and sight, from the server's own numbers. |
| [Movement](MOVEMENT.md) | The distance fits the speed that the character can have now. |
| [Characters on screen](CHARACTERS_ON_SCREEN.md) | Send only the characters that the player could see. |
| [PvP](PVP.md) | Scores come only from what the server saw. |
| [Missions](MISSIONS.md) | A goal was really reached, and the reward is given once. |
| [Teams and cabals](TEAMS_AND_CABALS.md) | The rank of both people. The client looks only at the one who asks. |
| [Chat and friends](CHAT_AND_FRIENDS.md) | The name of the sender comes from the server. |
| [Scripts](SCRIPTS.md) | Messages for developers and game masters are refused for everyone else. |

## Where to look things up

- [`RPC_CATALOG.md`](../protocol/RPC_CATALOG.md): the messages between client and server.
- [`PASSBLOB.md`](../protocol/PASSBLOB.md): what is inside many of the messages that the server sends.
- [`RDB_ENCRYPTION.md`](../protocol/RDB_ENCRYPTION.md): how the encrypted part of the game's files can be read.
- [`AS_NATIVE_MAP.md`](../AS_NATIVE_MAP.md): which window uses which function of the client.

Found a mistake, or got further than we did? Please tell us, so that the next person does not have to find it again.
