# TSW client network protocol (from static analysis of TheSecretWorldDX11.exe)

Status: framing, routing and the Universe login are **confirmed against a real login capture** (`tools/decode_capture.py`; every frame's CRC-32 matches).
"Confirmed" means read from the decompiled code at the cited address and/or observed in the capture.
"Inferred" means a strong reading that has not been checked byte by byte.

## Layers

| Layer | What | Where |
|---|---|---|
| Socket | TCP, asynchronous, on Boost.Asio (overlapped `WSASocketA`/`WSARecv`/`WSASend`). Honors the IE/WinHTTP proxy setting. | `0x890000`–`0x8a9000` |
| Network library | **BassiNet** (log channels `BassiNet/Proxy`, `/Dispatcher`, `/GameClient`, `/GameServer`, `/PlayerInterface`, `/HandlerBase`, `Protocol`) | `0x896000`–`0x89d000` |
| Compression | zlib deflate/inflate, switched on per connection by a control message | `0x897dc0` send, `0x897430` receive |
| Framing | 8-byte header plus payload | `0x898160` build, `0x896d10` parse |
| RPC | Generated proxies (client→server) and dispatchers (server→client) | see `RPC_CATALOG.md` |
| Payload types | BinaryStream values, plus protobuf messages for complex data | `proto/` |

## Frame (confirmed)

All values are big-endian.

```
+0  u32  length | (control << 31)   length = bytes AFTER this field (crc + payload), bits 0-30; >= 4
+4  u32  crc32(payload)             zlib crc32 (0x14eb240 -> 0x14eaf80, standard 0xEDB88320 tables)
+8  ...  payload[length - 4]
```

The receiver rejects a length below 4 or above the connection's limit ("HandleRead false, incorrect data packet payload="). In the capture, a 45-byte frame has length = 41 = 4 (crc) + 37 (payload). Several frames can share one TCP segment.

### Control messages (bit 31 = 1), confirmed in `0x896d10`

`payload[0]` is the control type:

| Type | Meaning |
|---|---|
| 0 | Enable compression: start inflating the incoming stream (`EnableReadCompression`, `0x897a80`) |
| 1 | Ping: the client answers with a type-2 control message (`0x897c90(…, 2)`) |
| 2 | Pong: the client computes the round-trip time in ms |
| other | "Unrecognized control message" |

### Compression (confirmed functions, inferred scope)

- **Send:** `deflate(strm, flush)` (`0x14ea4c0`) on a persistent `z_stream`, 32 KB output chunks (`0x897dc0`).
- **Receive:** `inflate(strm, Z_SYNC_FLUSH)` (`0x14e7e80`), 64 KB output chunks (`0x897430`).
- **Scope (inferred):** the receive path decompresses incoming bytes *before* parsing the 8-byte header, so once enabled the whole TCP byte stream, headers included, is one zlib stream.

## Data messages (bit 31 = 0)

Payload layout (confirmed in the capture):

```
u32 BE   routing_len
bytes    routing header: a protobuf message
           field 1 (message) destination endpoint { 1: fixed32 type/key, 2: varint instance }
           field 2 (message) source endpoint      { same shape; instance may be omitted }
           field 4 (varint)  method ID
bytes    arguments (BinaryStream, big-endian), in declaration order
```

- **Example:** the first client frame routes to endpoint `{0x0c384054, 1}` (the Universe server) from `{0x604ddba0, -}` with method 0.
- **Endpoint type = hash of the endpoint's name (confirmed 2026-11-11, `0x8965b0`, `EndpointID.cpp`).** The
  constructor `EndpointID(name, instance)` computes `h = h*31 + c` over the name's characters (signed `char`, 32-bit
  wrap; the scheme of Java's `String.hashCode`), stores the instance it is given (0 where the client builds its own
  endpoints) and logs "Endpoint <name>, hashed to value <h> which will be used for network traffic". The formula
  reproduces all 17 endpoint types seen in the captures. The server's agents are addressed by `hash("<X>Interface")`
  and the client's endpoints by `hash("<X>Agent")` (for example `0x0c384054` = `UniverseInterface`, `0x604ddba0` =
  `UniverseAgent`). `0xc72219c3`, which the decoders label as a second PlayerInterface type, is
  **`hash("EngineAgent")`**: `LoginConnectReady`, `ChatServerConnectReady` and `OverrideGameTweaks` are addressed to
  the client's Engine endpoint (they are still dispatched by their PlayerAgent source). Endpoint names the client
  constructs: the Agent/Interface pairs of Universe, Player, Game, GameChar(Project), CSPlayer, CSPlayerProject,
  Tradepost(Project) and Engine (`tools`: search the decompiled code for `FUN_008965b0(`).
- **Endpoint instances (observed in the captures, not yet traced in code):** calls to `UniverseAgent` use instance 1;
  calls to `PlayerAgent` use the player ID that the Universe `AckAuthenticate` returns (`cPlayerID`, the same value
  as `PlayerAgent.Authenticate`'s `nAccount`); calls to the game-server agents (GameAgent, GameCharAgent,
  GameCharAgentProject, CSPlayerAgent) use the character instance (`LoginCharacter.nCharInstance` =
  `Authenticate2.nClientInst`). Server frames mirror this in their source field. Checked over all captures
  (2026-11-11): `UniverseAgent` 11 of 11 connections; every other first use matches the player or character value
  sent earlier in the capture, except where the capture starts after login and the value was never sent. The client's
  own endpoints are addressed with small numbers that differ between sessions (1, 2, 4, 6, 18, 19, 46, 56, 58, 60
  seen); GameInterface and GameCharInterface show the same numbers with the same counts, which suggests one number per
  game connection for all of the client's endpoints there (not verified in code).
- **Dispatcher checks (confirmed, `0x43ae50`):** it logs "Got routed packet to *dest* from *source*" and drops packets whose "Endpoint instance is not matching" or that come "from unauthenticated connection".
- **Method ID (confirmed):** proxies finish with `send(stream, methodId)`.
  - **Hashed 32-bit IDs:** `PlayerAgentProxy`, `PlayerInterfaceDispatch`, and the Universe server→client messages (for example `UniverseInterface.Challenge` = `0x5254424a`).
  - **Sequential indexes 0..N:** all other interfaces, including Universe client→server (`InitiateAuthentication` = 0, `AnswerChallenge` = 1). The dispatchers `switch` on them, for example `GameCharInterfaceDispatch` at `0x479330`.
  - An index identifies a method only together with its interface. **Which interface (confirmed 2026-11-10, `0x43ae50`):** the client's `Dispatcher_t::Dispatch` takes the **source** endpoint's type from the routing header and dispatches only when it equals the dispatcher's own type; otherwise it forwards the frame (`0x43e550`). The destination serves only the endpoint-instance check. So a server frame from `hash("<X>Interface")` goes to `<X>InterfaceDispatch`, whatever its destination. This matters for the tradepost server: it writes to the character's `GameCharAgent` endpoint from `TradepostInterface` / `TradepostInterfaceProject`. Before this was known, the decoders read those frames by destination, which mislabelled every one of them as a GameCharInterface method ("ConnectedToCommunityServer ignored by client", "UpdateAggroStatus rejected or mismatched", "UpdateName mismatched"). Client-to-server frames are still named by destination; every captured one decodes that way.
- **Arguments (confirmed):** written in declaration order.
  - Integers are big-endian (`0x45af80`).
  - **Strings are `u16 BE length` + bytes**, as seen in the capture.
  - Complex arguments use the protobuf types in `proto/`.
- **Authentication gate (confirmed):** dispatchers refuse methods before the connection is authenticated ("… not possible before being authenticated!").

## Encryption

- **No transport encryption.** BassiNet frames are plaintext, protected only by CRC-32 and optionally zlib-compressed. The capture's frames are readable as-is.
- **OpenSSL** (`libeay32`/`ssleay32` 1.0.0e) is imported. Which code uses it is not traced: `net_callers.json` labels the callers of its import stubs "unknown". (An earlier version said "only by libcurl"; that had no support and is withdrawn, claims audit 2026-11-19.)
- **Login credentials are encrypted at the application level** (see `LOGIN_FLOW.md`): Diffie-Hellman with a fixed server key compiled into the client, then TEA. The function is `0x83f110`.
- **Correction:** the RSA bignum library (`lib/rsa/mpuint.cpp`, `0x1545ba7`) belongs to **FMOD**. Its callers are in FMOD's code block. It is not part of the login.

## Observed servers and endpoint types (captures)

From a 15-minute in-game capture (Savage Coast, an NPC mission conversation). All 17,735 BassiNet frames passed the CRC check, and the game connection's zlib stream decompressed cleanly. (The counts in this section come from `tools/decode_capture.py` runs whose results were not saved; they are not re-checked.)

How to read the table: the value is the endpoint *type* in the routing header, and the name after it is the RPC interface whose methods arrive at that endpoint. The type is the hash of the partner name (see "Endpoint type = hash of the endpoint's name" above): `0x0c384054` = `hash("UniverseInterface")` carries `UniverseAgent` methods. All 12 value/name pairs in this file and PASSBLOB.md were checked by `tools/verify_claims.py` (2026-11-19).

| Port | Server | Protocol | Endpoint types (routing field 1.1) → interface |
|---|---|---|---|
| 7000 | Universe Manager (account login) | BassiNet | `0x0c384054` UniverseAgent; client `0x604ddba0` UniverseInterface |
| 7002 | Player / character server (character select; login and logout of a character) | BassiNet, hashed IDs | `0x7d155738` PlayerAgent; client `0x82f20484`, `0xc72219c3` PlayerInterface |
| 7016 | Game (zone) server | BassiNet + zlib (control 0 from the server) | `0x6c67c147` GameAgent, `0xb171ce13` GameInterface, `0x8b87f791` GameCharAgent, `0xa9ecb95d` GameCharInterface; inferred: `0x28377648` GameCharAgentProject, `0xbbd560c8` CSPlayerAgent, `0x6dd55614` CSPlayerInterface |
| 7001 | Chat | **Standard IRC text, zlib-compressed both ways from the first byte** (`PASS`/`NICK`/`USER`, `JOIN`, `PRIVMSG`, `PING`/`PONG`, numerics) | n/a |

How the IDs were checked against traffic:
- Request and reply counts pair up exactly: `GameCharAgent.Ping`(141) ×178 ↔ `GameCharInterface.Pong`(139) ×178; `RequestAggroStatus`(0) ×57 ↔ `UpdateAggroStatus`(2) ×57; `UpdateQuestMarkerNPC`(34) ×663 ↔ `SetQuestMarker`(12) ×663.
- Control messages run in both directions: client ping ×15 ↔ server pong ×15, and server ping ×13 ↔ client pong ×13.

**Most game traffic is tunnelled.** 13,039 of 14,625 server→client frames are `GameInterface.PassBlob(b)`, and 2,125 of 3,105 client→server frames are `GameAgent.SignalPassBlob(BinaryStream&)`. Each blob carries a serialized game message identified by a hashed class ID; the classes are mapped in `PASSBLOB.md`.

## Servers / interfaces (from proxy and dispatcher names and log strings)

| Server | Client→server proxy | Server→client dispatcher | Notes |
|---|---|---|---|
| Universe Manager | `UniverseAgentProxy` (3), `PlayerAgentProxy` (24, hashed IDs) | `UniverseInterfaceDispatch` (2), `PlayerInterfaceDispatch` (21) | Account login. "Connecting to the Universe Manager at '%s'", config `UniverseAddr` |
| Territory Manager | | | "Connecting to the Territory Manager at '%s'", `Login_TerritoryAddress` |
| Game server | `GameAgentProxy` (7), `GameCharAgentProxy` (184), `GameCharAgentProjectProxy` (22) | `GameInterfaceDispatch` (14), `GameCharInterfaceDispatch` (140), `GameCharInterfaceProjectDispatch` (13) | `Authenticate2(clientInst, cookie, gameClientVersion…)` |
| CS (character/social) | `CSPlayerAgentProxy` (134) | `CSPlayerInterfaceDispatch` (135) | |
| Tradepost | `TradepostAgentProxy` (16), `TradepostAgentProjectProxy` (4) | `TradepostInterfaceDispatch` (5) | auction house |
| Chat | | | "ChatClient Connecting to", IRC text, zlib-compressed both ways (see the port table above) |

## Open questions

1. **Endpoint instances in code.** The routing header's field 1 is the target endpoint and field 2 the caller
   ([`tools/wireshark/README.md`](../tools/wireshark/README.md)). The *type* is now settled (the name hash in
   `0x8965b0`, above), and the captures show which login values the server-side instances equal ("Endpoint
   instances", above). Still to trace in code: where the client copies those values into its proxies, and how it
   numbers its own endpoints (the small destination instances; possibly the per-connection endpoint context that
   `0x4551c0` asserts to be non-zero, not verified).

Answered since this list was written (2026-11-11 review):
- *The login after the Universe step and the cookie flow*: traced in [`LOGIN_FLOW.md`](LOGIN_FLOW.md). The Universe
  `AckAuthenticate` returns the account ID, a cookie and the Territory Manager address; `PlayerAgent.Authenticate`
  (account, cookie, territory version) on the Territory Manager (the player server, :7002) leads to `LoginConnectReady`
  with the game-server address; `GameAgent.Authenticate2` (character, cookie, client version) logs in to the game
  server.
- *When compression starts*: on the game connection the **server** sends control 0 right after `AckAuthenticate` and
  `ReportServerID`, and PassBlob traffic follows; chat is zlib-compressed from the
  first byte; the Universe and Territory Manager connections stay uncompressed.
- *Item store* (capture `Shopping\Item_Store`, 2026-11-10): the store window is web content. While it is open the
  client makes about 40 short HTTP connections to `37.18.192.77:80` (and 11 attempts on `:443` that get no reply); no
  store-specific RPC method appears. Purchases reach the game connection only as their results:
  `GameCharInterface.AddItem`, `RemoveItem`, `UpdateTokenAmount`, `LockTemplate`, `SetItemStat`.
