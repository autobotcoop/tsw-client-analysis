# TheSecretWorldDX11.exe — Binary Map

All facts below were derived **only** from `TheSecretWorldDX11.exe` in this folder
(static analysis: PE headers, import table, RTTI, embedded strings, and Ghidra 12.1.4
decompilation). Nothing was executed. Function names in this document are names I
chose; the original PDB (`TheSecretWorldDX11.pdb`, GUID 3c37fe0c-9341-4041-ae18-5bef73e8bbf1)
is referenced by the binary but is not present.

> Note on the requested template: the method mentions *tricks* and *scoring*. This binary
> is an MMORPG client, not a trick/score game; those sections are replaced by the
> equivalent subsystems that exist here (abilities/game actions, server messages).

## 1. Identity

| Property | Value |
|---|---|
| SHA-256 | `03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d` |
| Format | PE32, x86 (32-bit), image base `0x400000` |
| Compiler | MSVC 2010 (CRT `___tmainCRTStartup` signature match) |
| Build branch | `E:\Dev-Env\BUILD\branch_tsw_v1.15\code\...` (from assert paths) |
| Functions (Ghidra) | 77,200 |
| RTTI classes | ~2,840 (`.?AV...@@`) |

### Sections

| Section | Range | Size |
|---|---|---|
| `.text` | `0x401000–0x16e3200` | 18.9 MB code |
| `PSFD00` | `0x16e4000–0x16e5e00` | 7.5 KB (PhysX/APEX data) |
| `.rdata` | `0x16e6000–0x1a76600` | 3.6 MB (vtables, RTTI, strings) |
| `.data` | `0x1a77000–0x369cc10` | 28 MB virtual (globals/singletons) |
| `.tls` / `.rsrc` / `.reloc` | `0x369d000+` | |

### Linked third-party components (from imports)

| Area | DLL(s) |
|---|---|
| Rendering | `d3d11.dll`, `dxgi.dll`, `d3dx11_43.dll`, `d3dx9_43.dll` (math helpers), `D3DCOMPILER_43.dll`, `Txaa.win32.dll` (NVIDIA TXAA), `substance_sse2_blend.dll` (Allegorithmic Substance textures) |
| Physics | `PhysX3_x86.dll`, `PhysX3Common_x86.dll`, `PhysX3Cooking_x86.dll`, `ApexFramework_x86.dll` (PhysX 3.2 / APEX) |
| UI | Scaleform GFx (statically linked, `Scaleform/*` sources), `Awesomium.dll` (embedded web views), GDI fonts |
| Input | Win32 messages (`USER32`), IME (`IMM32`); no DirectInput/RawInput imports |
| Audio | FMOD (statically linked, `fmod_autocleanup.h`, `DSPConnection*` classes), `WINMM`, `MSACM32` |
| Network | `WS2_32`, `MSWSOCK` (AcceptEx), OpenSSL (`LIBEAY32`/`SSLEAY32`), `WINHTTP`, Google protobuf (static) |
| Platform | `steam_api.dll`, `dbghelp` (MiniDumpWriteDump), `faultrep`, `PSAPI` |

## 2. Engine layout (source modules → address ranges)

MSVC emits each object file contiguously, so assert/log source paths found inside each
decompiled function show which module occupies which address range. Ranges below are
the address of the first function asserting with that file (inlined headers excluded).
Generated index: `decomp_raw/` (raw Ghidra pseudocode per function).

| Address band | Module (original source directory) |
|---|---|
| `0x402000–0x425000` | Application/platform: `WinMain`, `Platform.cpp`, `WindowsPlatform`, `FlowControl/*`, `OpenAutomateIF.cpp` |
| `0x417000–0x419000` | `DisplaySystem.cpp` (display/renderer façade singleton) |
| `0x425000–0x460000` | `GameClient.cpp`, `n3engineclient.cpp`, `ClientUniverseInterface.cpp`, `EndpointManager.cpp`, `Dispatcher.cpp`, `PlayerAgentProxy.cpp`, `GameAgentProxy.cpp` (client ↔ server endpoints) |
| `0x463000–0x470000` | `CoreDebug/Error.Windows.cpp` (assert `0x4643f0`), logging, `CoreTask/JobManager.cpp` |
| `0x4c7000–0x4db000` | Cameras: `camera.cpp`, `actioncamera.cpp`, `camerautils.cpp`, `dialoguecamera.cpp` |
| `0x50d000–0x540000` | `n3engine.cpp`, `n3dynel.cpp`, `n3playfield.cpp`, `n3command.cpp`, `n3tilemapsurface.cpp` (world/playfield, "dynel" = dynamic entity) |
| `0x7ae000–0x7c0000` | Lua: `LuaCallbacks.cpp`, `LuabindClassFactory.cpp`, `Luabind*` classes |
| `0x809000–0x817000` | `vehicle.cpp`, `vehiclealignment.cpp` |
| `0x820000–0x823000` | `soundengine.cpp`, `soundinterfacemodule.cpp` |
| `0x82f000–0x833000` | `GameClient_t` frame/network pump |
| `0x864000–0x866000` | `LuaScripts.cpp` |
| `0x886000–0x887000` | Profiler scope push/pop (`0x886ed0` / `0x886f40`) |
| `0x88c000–0x8a0000` | Networking: connections, message pump (`0x88e5d0`) |
| `0x8ae000–0x8b1000` | **Input**: `Input/*`, input event queue, keyboard/mouse/tablet devices |
| `0x8b2000–0x8bd000` | **Physics**: `PhysicsSimulator.cpp`, `PhysicsWorld.cpp`, `PhysicsMaterial.cpp` |
| `0x920000–0x92d000` | `ResourceManager.cpp`, `HTTPManager.cpp` |
| `0x94f000–0x977000` | `sound.cpp`, `soundresource.cpp`, `soundset.cpp` (FMOD wrapper) |
| `0x988000–0x989000` | `Message.cpp` |
| `0xa85000–0xb70000` | **UI**: `WindowController.cpp`, `Scaleform/ScaleformModule.cpp`, `Scaleform/FlashClipManager.cpp`, `GUIModule.cpp`, `Window.cpp`, `Scaleform/ASClasses/*` |
| `0xac4000–0xdf2000` | **Renderer ("Cheetah")**: `Platform/d3d11/*`, `Platform/Common/DeviceCommon.cpp`, `Thread/DeferredCommandBuffer.cpp` (render-thread command queue), `setup11.cpp` (D3D11 device), `Graphics.cpp`, environment, grass, ground, water, particles, shadows (`Shadows/Refactor/ASM.cpp`), SSAO, post-process framework, shader manager, texture loaders |
| `0xdf2000–0x16e3200` | **Exported, not yet mapped** (see §9) — expected to contain the rest of game code plus statically linked libraries (Scaleform core, Lua, FMOD, protobuf, Umbra) and the MSVC CRT (`0x1107xxx`) |

## 3. Entry point → main loop

```
entry                         0x1107da1   __security_init_cookie; ___tmainCRTStartup
 └ ___tmainCRTStartup         0x1107c34   MSVC 2010 CRT init
    └ WinMain                 0x402f30    (Ghidra: FUN_00402f30)
       ├ read config: "Universe/Owner", "BugserverAddr", "BugserverURL", "Project"
       ├ CoInitialize / CoInitializeSecurity
       ├ new WindowsPlatform_c   (vtable 0x1871850) -> g_Platform (0x24882c8)
       ├ SteamAPI_Init           -> Platform::OnSteamAvailable (vt+0x18)
       ├ stderr.txt / ClientLog.txt / dbDebug.conf logging setup
       ├ "HttpPatchFolder" check -> ShellExecute("ClientPatcher.exe") and exit if outdated
       ├ CreateSplashWindow     0x402ba0   class "Splash", 640x360
       ├ g_Platform->Init()      vt+0x04 = 0x422fc0
       │    DestroyWindow(splash)
       ├ g_Platform->Run()       vt+0x10 = 0x423690   <- MAIN LOOP
       ├ g_Platform->Shutdown()  vt+0x0c = 0x423530
       └ SteamAPI_Shutdown, ExitProcess(0)
```

### `WindowsPlatform_c` vtable (`0x1871850`)

| Slot | Address | Name (chosen) | Role |
|---|---|---|---|
| +0x00 | `0x41f470` | `~WindowsPlatform_c` (scalar deleting dtor) | |
| +0x04 | `0x422fc0` | `Init` | remote-session check, `RegisterClassExA("TSW")`, `CreateWindowExA("The Secret World")`, display init (`DisplaySystem_t` vt+4), "Failed to initialize rendering subsystem", window centring, `InitGameSystems` (`0x420830`) |
| +0x08 | `0x4241b0` | `Frame` | signals worker event, ensures `G15Handler_c` (Logitech LCD), `G15Handler::Update`, `Platform::Tick` (`0x421170`) |
| +0x0c | `0x423530` | `Shutdown` | |
| +0x10 | `0x423690` | `Run` | **main loop** (see below) |
| +0x14 | `0x423750` | `OnWindowActivate` | |
| +0x18 | `0x424210` | `OnSteamAvailable` | sets `g_SteamAvailable` |
| +0x1c | `0x424220` | | |
| +0x20 | `0x423790` | `WndProc` | Win32 message handler (forwarded from static wndproc `0x423770`) |

### Main loop — `WindowsPlatform_c::Run` (`0x423690`)

```
log "MAIN: Starting client main frame loop."
do {
    if (!(flags & RENDER_THREAD_PUMPS_MESSAGES)) {
        DeferredCommandBuffer::Enqueue(...)   0x4225f0  (render-thread sync point)
        this->Frame();                        vt+0x08
    } else {
        PumpMessages();                       0x423610  PeekMessage/DispatchMessage, WM_QUIT -> m_Quit
    }
} while (!m_Quit);
return m_ExitCode;
```

### Per-frame tick — `Platform::Tick` (`0x421170`, `Platform.cpp`)

1. `GetTickCount`, frame counter `g_FrameNumber++`, `ResourceManager::Update` (`0x920640`).
2. Frame-rate cap: if `m_MaxFps` set, `SleepEx(1000/m_MaxFps - elapsed)`; the time saved is the one from before the sleep, so the cap lets too many frames through ([`systems/TIME_AND_SMOOTHING.md`](systems/TIME_AND_SMOOTHING.md)).
3. `Client_t::RunNetwork` (vt+0x78 = `0x8315a0`): pumps each connection (`Connection::Pump` `0x88e5d0`).
4. Timers, `InputQueue::Drain` (`0x8ae580`), `Client_t::Update` (vt+0x80 = `0x8316a0`).
5. `FlowControlModule_t::Update` (`0x427730`) — login → character select → playfield state machine.
6. Game-time/world update, `FacebookInterface::Update`, GUI/Scaleform update, sound update (`0x820aa0`).
7. Time-of-day (`vTimeScale >= 0.0` assert, clamps hour to [0, 23.95]).
8. `DisplaySystem` present/foreground handling, render submission via deferred command buffer (`0xc14c20`).
9. While the loading screen of a teleport is up: steps 3 to 6 only every 500 ms, then `SleepEx(0)`; drawing goes on (corrected 2026-12-23; it is not about a minimised window).

## 4. Renderer ("Cheetah", Direct3D 11)

| Function | Address | Notes |
|---|---|---|
| `DisplaySystem_t::GetInstance` | `0x417660` | singleton at `0x24882c4`; asserts "Did you try to access the display too early/late" |
| `CreateDXGIFactory` wrapper | `0xc11a80` | stores `IDXGIFactory*` at `0x2488834` |
| `Cheetah::SetupDevice11` | `0xc27f50` | `setup11.cpp`: enumerates adapters (detects "NVIDIA PerfHUD"), `D3D11CreateDevice(adapter, ..., 7 feature levels)`, `CreateSwapChain`, fallback mode search ("Failed to create the swap chain, error code: 0x%x. Trying to find a fallback mode...") |
| Globals | `0x2488838` adapter, `0x248883c` output, `0x2488840` `ID3D11Device`, `0x2488844` immediate context, `0x2488848` swap chain |
| State before drawing | `0xcf87c0` | sets only the states that changed since the last draw call; four draw functions use it (`0xcf0bc0`, `0xcf0cc0`, `0xcf0c40`, `0xcf0d40`) |
| `DeferredCommandBuffer` | `0x4225f0` et al. | main thread records closures (`FastDelegate`) into a double-buffered queue; render thread executes (`Thread/DeferredCommandBuffer.cpp`, 1,100+ call sites) |

How one frame is drawn, step by step: [`systems/DRAWING_A_FRAME.md`](systems/DRAWING_A_FRAME.md).
What is drawn and in how much detail: [`systems/WHAT_IS_DRAWN.md`](systems/WHAT_IS_DRAWN.md).
The ground, the grass and the water: [`systems/GROUND_GRASS_WATER.md`](systems/GROUND_GRASS_WATER.md).
What surfaces are made of (materials): [`systems/MATERIALS.md`](systems/MATERIALS.md).
Particles and effects: [`systems/PARTICLES_AND_EFFECTS.md`](systems/PARTICLES_AND_EFFECTS.md).
The ground and the walls (collision): [`systems/COLLISION.md`](systems/COLLISION.md).
Finding a way (pathfinding): [`systems/PATHFINDING.md`](systems/PATHFINDING.md).

Every source file the client names, with the functions that name it: [`tools/ghidra/source_files.tsv`](tools/ghidra/source_files.tsv).

Which Direct3D methods the client calls, how often and from which functions, and what the ten most used
global objects are: [`INDIRECT_CALLS.md`](INDIRECT_CALLS.md). All global variables, counted: [`GLOBALS.md`](GLOBALS.md).

Render classes from RTTI: `RenderThread`, `RenderPipeline`, `RenderStage`, `RenderOperator`, `RenderSurface`,
`RenderTargetGroup`, `CheetahDevice_c`, `CheetahRenderContext_c`, `CheetahTexture2D_c/3D/CUBE`,
`DepthPrepassShader_c`, `ModelColorPassShader_c`, `GrassShader_c`, `RiverShader_c`, `HUDRenderer`, `SSAO`, `ASM` shadows.

## 5. Input

No DirectInput or RawInput: all input arrives through Win32 messages.

```
WindowsPlatform_c::WndProc   0x423790
  ├ GUI hook first: 0xc0ee70 (DXUT GUI) – consumes message if handled
  ├ WM_SIZE/ACTIVATE/SETFOCUS/KILLFOCUS/CLOSE/ACTIVATEAPP/SETCURSOR
  ├ WM_MOUSEMOVE..WM_MOUSEHWHEEL (0x200–0x20d) -> Mouse_HandleMessage 0x8aff90
  └ WM_KEYDOWN/UP/CHAR, WM_SYSKEY*, IME (0x281–0x291) -> Keyboard_HandleMessage 0x8ae970
        ├ WM_KEYDOWN/WM_SYSKEYDOWN -> Keyboard_OnKey 0x8aeac0  (modifier bits via GetKeyState, ToUnicodeEx)
        └ WM_KEYUP/WM_SYSKEYUP     -> 0x8aec80
All of the above -> InputQueue_Push 0x8ae720   (100-slot ring buffer of 64-byte events, CRITICAL_SECTION)
Main thread:        InputQueue_Drain 0x8ae580  (dispatches by event type 1..14 to keyboard/mouse/text/hotkey handlers)
```

Classes: `InputDevice_c`, `KeyboardDevice_c` (vt `0x18fc530`), `MouseDevice_c` (vt `0x18fc57c`),
`InputConfig_t`, `CoreHotkeyDispatcher`, `MouseSelection_c`, `TabletDevice` (`0x8ae480`).

## 6. Physics (PhysX 3.2 + APEX)

| Function | Address | Notes |
|---|---|---|
| `PhysicsSimulator::PhysicsSimulator` | `0x8b2a00` | `PxCreateFoundation`, `PxCreateBasePhysics`, `PxRegisterArticulations/HeightFields/PCM`, `PxCreateCooking`, optional CUDA context (GPU PhysX), `NxCreateApexSDK` |
| `PhysicsWorld::PhysicsWorld` | `0x8b45d0` | creates `PxScene`, debug-render user ref |
| `PhysicsMaterialsList` | `0x8b9620`, `0x8ba5a0` | material table |
| Globals | `0x248856c` `PxFoundation*`, `0x2488568` physics SDK, `0x2488570` CUDA ctx | |

Classes: `PhysicsActor`, `PhysicsRigidStatic/Dynamic`, `PhysicsBox/Capsule/Sphere/TriangleMeshGeometry`,
`PhysicsCPUDispatcher`, `PhysicsDebugRenderWorld`. Character movement is a separate system
(`CoreGameMovement`, `MovementBlocker`, `vehicle.cpp`); PhysX is used for ragdolls/cloth/debris
(APEX) and collision queries.

## 7. Gameplay, networking, scripting (replaces "tricks" and "scoring")

- **Client object**: `Client_t` (ctor `0x424770`, singleton `0x24884dc`, primary vtable `0x18718b4`).
- **Flow control**: `FlowControlModule_t` (ctor `0x425bb0`, singleton `0x24882dc`), state `"PlayingStartupSequence"` etc.
- **Network**: `Client_t::RunNetwork` `0x8315a0` (`GameClient.cpp`, `canRun` re-entrancy guard). Server → client messages are
  "IIR" classes (e.g. `QuestUpdateIIR`, `GuildUpdateIIR_c`, `GameCodeDynelFullUpdateIIR`), some protobuf-based (`*Proto` classes).
- **Abilities/combat**: `GameActionBase`, `GameActionList`, `SpellData.cpp`, `GameActionFactory.cpp`, `CoreTargeting`.
  Damage/score are computed server-side; the client renders results from IIRs.
- **Scripting**: Lua (`LuaCallbacks.cpp`, `Luabind*` classes: Camera, Character, Dynel, GUI, Playfield, Sound, Spell…),
  plus a server-driven script command VM (`scriptcommands/*ScriptCommand.cpp`, ~100 commands).

## 8. UI

`WindowController.cpp`, `GUIModule`, Scaleform (`ScaleformModule.cpp`, `FlashClipManager.cpp`, `FlashFile.cpp`,
ActionScript bridge classes `AS*`: `ASQuests`, `ASGroupFinder`, `ASDialogue`, `ASDynels`), Awesomium web views
(in-game browser/shop), DXUT-based debug GUI (`GuiDXUTWrapper.cpp`, `DXUTgui.cpp`), `HUDRenderer`, `RegionMapRenderer_c`.

## 9. Coverage and open items

| Item | Status |
|---|---|
| Entry → WinMain → main loop → per-frame tick | **Done** (decompiled, see `src/`) |
| Renderer device setup | Located; core functions decompiled |
| Input pipeline | Done |
| Physics init | Done; per-frame simulate step not yet located |
| UI / Scaleform | Modules located. The **ActionScript ↔ C++ binding map** is done: see `AS_NATIVE_MAP.md` / `as_native_map.json`. 721 of 765 native AS methods are mapped to their C++ handler. The other 44, each with its reason in the map: 21 are declared in AS but absent from this exe, 14 are constructors, 7 are registered only on a different class, and 2 have a name string with no matching binding pattern (`DialogIF.SetText`, `PetitionBrowser.OpenBrowser`). `decomp_named/` is a copy of the raw pseudocode with these names applied (`AS_<Class>_<Method>`), at function definitions and call sites; `decomp_raw/` is unchanged. Rebuild it with `tools/make_named_copy.py`. Ghidra script: `tools/ghidra/ApplyASNames.java`; Ghidra 12.2 project: `ghidra_project/TSW.gpr`. UI source code (598 `.as` files, 138 `.fla` files) is in `game_src/Data/Gui/Customized/Flash/Sources/`. Regenerate with the `tools/*.py` scripts. |
| Lua scripts and shaders | **Done**: see `LUA_SHADER_MAP.md` / `lua_shader_map.json` (tools: `lua_names.py`, `lua_shader_map.py`). The Lua scripts in `Data/prog/script` drive the Cheetah post-process pipeline through 8 C++ classes, which `luaL_register` (`0x1583ae0`) registers as `{name, lua_CFunction}` tables. That gives 190 Lua-callable functions in 18 tables, including the Lua standard library, and 41 named render callbacks registered at startup. Shaders: `shaders*.xml` maps ShaderObject names, which the exe requests by name, to HLSL files and C++ flag structs. Ten bloom/DOF techniques used by scripts are not in the shipped `.fx` files, and 8 script callbacks are absent from the exe (stale scripts). These names are included in `tools/ghidra/as_names.tsv` and `decomp_named/`. |
| Library tagging | **Done**: see `LIBRARY_MAP.md` / `library_tags.json` (regenerate with `tools/tag_libraries.py`). Funcom code is ≈49,250 functions (64% of functions, 69% of code bytes), almost all in one block `0x401000–0x10a0e20`. Third-party code ≈29%: Scaleform 13%, FMOD 3%, plus PhysX ext, Umbra/dPVS, CRI Movie/ADX, Boost 1.42, luabind 0.9.1, protobuf, libcurl, Lua 5.1.4, libpng, zlib 1.2.5, TBB 3.0, NVTT (alg_nv), amBX, TinyXML, mhook, xdelta3. Unknown ≈6.6%, all in the library area. About 1.9% of Funcom functions are named so far (~916). |
| Third-party versions (from game install) | PhysX 3.2.0.1, APEX 1.2.0.1, Awesomium 1.6 RC3, OpenSSL 1.0.0e, ICU 4.6, CUDA rt 3.0.9. `d3d11.dll`/`dxgi.dll` in the install are DXVK, not Funcom's. |
| Raw pseudocode export | **Complete** (2026-11-08). Of 77,199 functions: 76,511 written to `decomp_raw/functions/`, 670 external imports (no body), and 18 failed. The earlier stall was `FUN_00df1920`, which never finishes decompiling; it now hits a 60 s per-function timeout. The 18 failures: 11 hit the 60 s timeout (0x705300, 0xdf1920, 0x1199c50, 0x119bf00, 0x119dfc0, 0x11a0450, 0x11a3e90, 0x11a7780, 0x13ac7b0, 0x1657880, 0x1694b70), and 7 failed with a Ghidra "Unable to find unique hash for varnode" error (0x15f5ba0, 0x15f79a0, 0x15f9930, 0x15fc280, 0x15fdeb0, 0x15ffe80, 0x1601c00). Use assembly for these. |

### Helper functions (recognised once, used everywhere)

| Address | Name | |
|---|---|---|
| `0x4643f0` | `CoreAssert(expr, file, line, fatal)` | source of all file/line info |
| `0x550900` | `LogPrintf(level, fmt, ...)` | |
| `0x46ee80` | `Log_IsChannelEnabled(cfg, level, channel)` | |
| `0x882d10` | `CoreAlloc(size, align, flags)` | |
| `0x883070` | `CoreFree(ptr)` | |
| `0x40d550` | `operator new` (game heap) | |
| `0x886ed0` / `0x886f40` | `ProfileScope::Enter/Leave` | |
| `0x40cf40` | `std::string::assign(const char*, len)` | |
| `0x4022b0` / `0x402300` | `std::string` ctor / dtor | bracket every AS method registration |
| `0xba08e0` (one per class) | `ActionScriptClassDecl<asc::ASxxx>` setup | pairs the AS class name string with the C++ `asc::` class |
| `0x83aac0` / `0x83abe0` | `Config::GetString/GetInt(key)` | |
