# The global variables of the client

A global variable has a fixed address in the program. This page says how many there
are, which ones most of the code uses, and where the client keeps its fixed objects.
All of it is **static reading** of `TheSecretWorldDX11.exe`; no run of the client has
confirmed it. No name on this page is a formal name.

The program file lists every place that holds an absolute address (its relocation
table), so every place in the file that names a global is counted.

## How many (counted)

195,358 places in the program name 70,441 addresses of its data section.
6,884 of these are type records of C++ classes. The other 63,557 are variables, or
parts of one: an object or a table can show up under several addresses.

- 51,699 are used by one function only, 490 by none that is known.
- 44,598 addresses are written directly by exactly one function.
- 1,608 are read, and no place that names them changes them, so they look like
  constants. A write to the address before, or through a pointer, is not ruled out.

| What the address holds, as the code uses it | Addresses |
|---|---|
| a 32-bit value | 41,020 |
| only its address is used | 14,399 |
| a 32-bit fraction | 2,752 |
| used as a byte and as 32 bits | 1,910 |
| a byte | 887 |
| a value of 8 or 16 bytes | 735 |
| a C++ object of known class | 659 |
| an address of constant data | 302 |
| a text | 242 |
| the address of a function | 210 |
| a 64-bit fraction | 106 |
| a 16-bit value | 106 |
| the address of another global | 85 |
| used in more than one way, or rare | 144 |

## The most used, and those already known

Functions: how many functions name the address. A dash means that nobody has read
yet what it is.

| Address | What it is | Functions | of these, writing | Source |
|---|---|---|---|---|
| `0x1a7a500` | the compiler's security cookie | 9,045 | 1 | HISTORY.md line 268 |
| `0x1dd30d4` | the global memory heap of the Scaleform library | 2,607 | 4 | HISTORY.md line 2688 |
| `0x2492098` | a flag: the log system is set up | 2,196 | 2 | HISTORY.md line 2716 |
| `0x2490660` | the settings of the log system | 2,190 | 4 | HISTORY.md line 2716 |
| `0x1ac80e3` | the flag that switches logging on | 2,184 | 1 | HISTORY.md line 672 |
| `0x24883c0` | `N3EngineClientProject`, the engine object | 1,329 | 2 | HISTORY.md line 2686 |
| `0x248b264` | the queue of calls for the drawing thread (`DeferredCommandBuffer`) | 1,149 | 2 | HISTORY.md line 2716 |
| `0x1ae6e6c` | a memory pool; destroyed interface objects go back to it | 611 | 0 | HISTORY.md line 2716 |
| `0x1de8710` | `nvapi_QueryInterface`, the entry of NVIDIA's driver library | 506 | 2 | HISTORY.md line 2716 |
| `0x1de8718` | a function got from NVIDIA's library | 506 | 2 | HISTORY.md line 2716 |
| `0x1de871c` | a function got from NVIDIA's library | 506 | 2 | HISTORY.md line 2716 |
| `0x1de8744` | - | 506 | 1 |  |
| `0x2488530` | a counter of the message buffers in use | 442 | 0 | HISTORY.md line 2716 |
| `0x1a99980` | a pointer to the shared data of the FMOD sound library | 410 | 39 | HISTORY.md line 2716 |
| `0x2488404` | an object with lists of receivers for notices to the player | 386 | 2 | HISTORY.md line 2716 |
| `0x24d2eec` | the head of a sorted table (`std::map`); its content is not read | 371 | 1 | HISTORY.md line 2716 |
| `0x24883ec` | looks like the store of the game's texts; made at the first use | 358 | 358 | HISTORY.md line 2716 |
| `0x24e4508` | the string object used when there is no other | 335 | 0 | HISTORY.md line 2485 |
| `0x262f854` | an empty ID, first half; set up at the first use | 308 | 308 | HISTORY.md line 2716 |
| `0x262f858` | the same ID, second half | 308 | 308 | HISTORY.md line 2716 |
| `0x262f85c` | the flag that this ID is set up | 308 | 308 | HISTORY.md line 2716 |
| `0x1a9e9b0` | the empty text that Protocol Buffers messages start with | 305 | 1 | HISTORY.md line 2716 |
| `0x2488744` | the arguments of the running call from an interface script | 274 | 274 | HISTORY.md line 2716 |
| `0x25e57d0` | a lock of the interface code | 248 | 0 | HISTORY.md line 2716 |
| `0x24885bc` | `ResourceManager_c` | 232 | 2 | HISTORY.md line 2716 |
| `0x25e5468` | `WindowController_c` | 157 | 3 | HISTORY.md line 2706 |
| `0x2488844` | `ID3D11DeviceContext` | 154 | 2 | HISTORY.md line 2706 |
| `0x2488840` | `ID3D11Device` | 51 | 2 | HISTORY.md line 2706 |
| `0x207b944` | `HeapAllocator` | 43 | 2 | HISTORY.md line 2686 |
| `0x2488394` | `CameraFactoryProject` | 24 | 1 | HISTORY.md line 2686 |
| `0x2488388` | `ClientTargetingModule` | 32 | 2 | HISTORY.md line 2686 |

## Where the fixed objects stand

At 659 addresses the table of a class with known type is written, or stands there from
the start, so an object of that class, or a part of one, begins there. A
constructor first writes the tables of the base classes, so one address can stand
under a class and under its base. Template classes are left out here, and under
"Others" also the classes with more than three addresses: `DistributedValue_c` (18), `Message` (6), `SignalTarget` (388), `boost::system::error_category` (4), `type_info` (27).

**Cameras**

- `ActionCamera_c`: `0x262f878`
- `CameraEffect_c`: `0x2630040`, `0x26300c4`
- `CameraFactoryProject`: `0x348242c`
- `CharacterCreationCamera`: `0x262fea0`
- `CharacterSelectionCamera_c`: `0x262fed4`
- `CinematicCamera`: `0x34826d0`
- `CinematicCameraImpl`: `0x34826d0`
- `DeathCamera_c`: `0x262ff00`
- `DefaultCameraFactory`: `0x1e125b8`
- `DialogueCamera_c`: `0x262fd98`
- `GodCamera`: `0x262fa28`
- `RollCameraEffect_c`: `0x26300c4`
- `ShakeCameraEffect_c`: `0x2630040`
- `StaticCamera`: `0x262ffd4`
- `TrackingCamera_c`: `0x262ff70`

**Character states**

- `CharacterStateBase`: `0x2630554`, `0x2630e5c`, `0x2630e64`, `0x2630e6c`, `0x2630e74`
- `CharacterStateCombat_c`: `0x2630e6c`
- `CharacterStateLimbo_c`: `0x2630e64`
- `CharacterStateNormal`: `0x2630e74`
- `CharacterStateShutdown`: `0x2630e5c`
- `CharacterSubstateActiveBlocking_c`: `0x2630ed4`
- `CharacterSubstateBase_c`: `0x263055c`, `0x2630e7c`, `0x2630e84`, `0x2630e8c`, `0x2630e94`, `0x2630e9c` and 7 more
- `CharacterSubstateCharged_c`: `0x2630ecc`
- `CharacterSubstateCharmed_c`: `0x2630ec4`
- `CharacterSubstateCinematic_c`: `0x2630ebc`
- `CharacterSubstateCrouch_c`: `0x2630eb4`
- `CharacterSubstateFeared_c`: `0x2630eac`
- `CharacterSubstateJumping`: `0x2630e7c`
- `CharacterSubstateKnockedback_c`: `0x2630ea4`
- `CharacterSubstateNoMovement`: `0x2630e84`
- `CharacterSubstateRooted_c`: `0x2630e9c`
- `CharacterSubstateSneaking_c`: `0x2630e94`
- `CharacterSubstateStunned_c`: `0x2630e8c`

**How characters stand and move**

- `AlignmentMode`: `0x34825c8`, `0x34825d0`, `0x34825d8`, `0x34825e0`, `0x34825e8`, `0x34825f0` and 2 more
- `ClimbingAlignmentMode`: `0x34825c8`
- `DeadAlignmentMode`: `0x34825f0`
- `DivingAlignmentMode`: `0x34825d8`
- `FallingAlignmentMode`: `0x34825e8`
- `FlyingAlignmentMode`: `0x34825d0`
- `KnockbackAlignmentMode`: `0x34825f8`
- `NoControlMode_c`: `0x2630a68`
- `NormalAlignmentMode`: `0x3482600`
- `SwimmingAlignmentMode`: `0x34825e0`
- `VehicleControlMode_c`: `0x2630a68`

**Drawing**

- `Draw_n::LinePainter`: `0x1b069b0`, `0x1b06ab0`
- `Draw_n::PolyPainter`: `0x1b06920`, `0x1b06a20`
- `Draw_n::TextPainter`: `0x1b0690c`
- `Graphics_n::EmitterRasterizer_c`: `0x1b07330`
- `Graphics_n::EnvironmentData_c::EnvironmentDataDebugRender_c`: `0x34abb80`
- `Graphics_n::GuiConsole_c`: `0x34a5278`
- `Graphics_n::MTexture`: `0x3482258`
- `Graphics_n::visibility::QueryParams`: `0x1b0d9bc`
- `Graphics_n::visibility::UmbraQueryParams`: `0x1b0d9bc`
- `Graphics_n::visibility::impl::UmbraTraceServices`: `0x262b3f0`
- `HUDRenderer`: `0x1b0dab0`

**Sound**

- `FMOD::PlayModeNullState`: `0x1e11574`
- `FMOD::PlayModeRandom`: `0x1e1155c`
- `FMOD::PlayModeRandomNoRepeat`: `0x1e11564`
- `FMOD::PlayModeSequential`: `0x1e11580`
- `FMOD::PlayModeShuffled`: `0x1e1156c`
- `FMOD::RIFF::SkipChunkReader`: `0x1e115a4`
- `LOSAudioOcclusion`: `0x3480d28`
- `SoundEngineParametersUpdater`: `0x1ac8904`
- `snd::Definitions`: `0x24d67b0`

**Interface (Scaleform)**

- `Scaleform::AcquireInterface`: `0x1dd304c`
- `Scaleform::DefaultAcquireInterface`: `0x1dd304c`
- `Scaleform::Log`: `0x1dd30ec`
- `Scaleform::RefCountImplCore`: `0x1dd30ec`, `0x1dd3880`, `0x3482c50`
- `Scaleform::SysAllocBase`: `0x25e5450`
- `Scaleform::SysAllocMalloc`: `0x1e125c0`
- `ScaleformAllocator`: `0x25e5450`
- `SfLogRouter`: `0x3482c50`

**Physics**

- `PhysicsErrorCallback`: `0x3480cc8`
- `physx::PxAllocatorCallback`: `0x1ac8dbc`
- `physx::PxErrorCallback`: `0x3480cc8`
- `physx::apex::NxResourceCallback`: `0x1ac8dc4`
- `physx::apex::NxUserRenderResourceManager`: `0x3480568`
- `physx::pxtask::CpuDispatcher`: `0x1ac8dc0`

**Lua**

- `Lua::CoreGameLua`: `0x262f7ec`
- `Lua::LuaCallbacks`: `0x263067c`
- `Lua::LuaEvent`: `0x26309f4`

**Visibility (Umbra, DPVS)**

- `DPVS::VisibilityQuery::FrameTimeStamp`: `0x1a989f4`
- `DPVS::VisibilityQuery::PortalTimeStamp`: `0x1a989ec`
- `Umbra::VisibilityQuery::FrameTimeStamp`: `0x1a98478`
- `Umbra::VisibilityQuery::PortalTimeStamp`: `0x1a98470`

**Others**

- `BehaviorControlTree`: `0x34abd90`
- `Cinematic`: `0x26300e8`
- `ClientVisualEffects`: `0x2630dc0`
- `CoreTables`: `0x3480460`
- `EffectPackageTweaks`: `0x34abd78`
- `HTTPManager_c`: `0x34ac400`
- `HeapAllocator`: `0x25e5454`
- `IOBase`: `0x1ae7440`, `0x348ce1c`, `0x34a5228`
- `IOBuffer`: `0x34a5228`
- `IOFile`: `0x1ae7440`, `0x348ce1c`
- `InstanceManager_t`: `0x34811c0`
- `ItemPreview`: `0x2630ee0`
- `Json::JsonNull`: `0x1ac8e60`
- `KeyboardDevice_c`: `0x24d4a10`
- `MemoryBenchmark_c`: `0x34a4df0`
- `MouseSelection_c`: `0x34abdc0`
- `ObjectPipe`: `0x24e45a0`
- `OnlinePreferencesManager`: `0x34abc88`
- `Pathfinding_n::NavCellTree_c::NavCellEdgeComparator_c`: `0x1ac8db4`, `0x1ac8db8`
- `Pathfinding_n::NavCellTree_c::NavCellXEdgeComparator_c`: `0x1ac8db8`
- `Pathfinding_n::NavCellTree_c::NavCellZEdgeComparator_c`: `0x1ac8db4`
- `ProcDebugSignals_c`: `0x1b0e388`
- `ProtoSerializedBase`: `0x24d46e8`, `0x3482810`, `0x34ac73c`
- `PtrTarget_c`: `0x1ac8e60`, `0x1b0dcf8`
- `ScenarioPacket`: `0x3482810`
- `SceneHelper`: `0x1ac8aa8`
- `ScryOptionsBox`: `0x1b0dcf8`
- `ServerTime_c`: `0x26305f8`
- `StatUsageStatistics`: `0x1ac8aac`, `0x1ac8ac8`
- `Thread_c`: `0x2630178`, `0x34ac400`
- `TimelineEffectFactoryImpl`: `0x1ac8af8`
- `UserRenderResourceManager`: `0x3480568`
- `VoiceTweaks`: `0x34abd44`
- `WeakPtrTarget_c`: `0x1ac8e60`
- `alg_nv::AssertHandler`: `0x1e12468`
- `ambx::Manager`: `0x2630170`
- `asc::ConversationState`: `0x34ab690`
- `boost::asio::error::detail::misc_category`: `0x262fd14`
- `boost::asio::error::detail::ssl_category`: `0x262fd10`
- `corelogger::LoggerBase`: `0x3480444`
- `jminternal::TBBSchedulerObserver`: `0x1ac893c`
- `n3DynelFactory`: `0x1ac89c4`
- `std::_Generic_error_category`: `0x1a799a0`
- `std::_Iostream_error_category`: `0x1a799a8`
- `std::_System_error_category`: `0x1a799b0`
- `std::bad_alloc`: `0x1b915ac`, `0x1b915c0`
- `std::error_category`: `0x1a799a0`, `0x1a799a8`, `0x1a799b0`
- `tbb::internal::task_scheduler_observer_v3`: `0x1ac893c`
- `tbb::strict_ppl::internal::concurrent_queue_page_allocator`: `0x24d484c`, `0x262c6e0`

## Objects behind a global pointer

Most large objects are made on the heap, and a global holds the pointer. Every
function was followed from the constructor to the store: 5,699 globals get a
pointer or an address, and for 1,448 of them the class of the object is known. The
list says which class **can** be there, not that it always is.

Listed are 142 globals. Left out are 113 for Protocol Buffers messages, 226 of
bought or free libraries, and all template classes.

- `ACHACars_c`: `0x24883e8`
- `AcgItemData_t`: `0x2488474`
- `ActionModeController_c`: `0x249ac24`
- `ActionModeTargetingFSMDef`: `0x348ce10`
- `CameraFactoryProject`: `0x2488394`
- `ChatBubbleGUIModule_c`: `0x2488714`
- `ChatGUIModule_c`: `0x248840c`
- `ChatWindowController_c`: `0x2488400`
- `CheetahPrefsController`: `0x2488378`
- `ClientServerPerfTracker`: `0x24884e4`
- `ClientTargetingModule`: `0x2488388`
- `ComboGUIIF_c`: `0x24d3c1c`
- `CommandInterpreter_c`: `0x24883fc`
- `ControlCenterModule_c`: `0x24886f8`
- `CoreFriendsListClient`: `0x2488450`
- `CoreGameInterface`: `0x24884b8`
- `CoreGuild_c`: `0x24d2cdc`
- `CoreShortcutBarIF`: `0x262e998`
- `CoreWorldStats`: `0x24883b4`
- `DirectionalShadowMap`: `0x248b528`, `0x248b540`
- `DisplaySystem_t`: `0x24882c4`
- `DockingController_c`: `0x248bae4`
- `EffectManager`: `0x2488438`
- `EffectPackagePreloader`: `0x348ce14`
- `FadeGUIModule_c`: `0x2488708`
- `FeedbackGUIModule_c`: `0x2488710`
- `FileSystemSource_c`: `0x24885f0`
- `FlagEntry`: `0x24d3200`
- `FriendListController_c`: `0x2488410`
- `G15Handler_c`: `0x24882e0`
- `GameActionList`: `0x35069d4`
- `GameData::DataTableManager_c`: `0x24883bc`
- `GameTimeParametersUpdater`: `0x2488380`
- `GameTime_t`: `0x248837c`
- `GameplayPreview`: `0x248bab4`
- `GlobalEffectController_c`: `0x24885a4`
- `GlobalTeam_c`: `0x24883ac`
- `Graphics_n::EnableParallaxVariable_c`: `0x248b2e8`
- `Graphics_n::New_SkyDome_c`: `0x25e7d2c`
- `Graphics_n::ParticleFog_c`: `0x248b548`, `0x25e7d28`
- `Graphics_n::PerformanceGraph_c`: `0x248b560`
- `Graphics_n::RCamera_t`: `0x248b240`, `0x248b244`
- `Graphics_n::RainSnow_c`: `0x25e7d34`
- `Graphics_n::RenderableDebugRender_c`: `0x248b274`
- `Graphics_n::SWFTextureManager`: `0x207c32c`
- `Graphics_n::SkyPlaneStatic_c`: `0x25e7d30`
- `Graphics_n::WaterSplash_c`: `0x25e7d3c`
- `Graphics_n::detail::RenderThread`: `0x207c398`
- `Graphics_n::visibility::impl::UmbraTraceServices`: `0x1a98178`
- `GroundQueryBuffer`: `0x24885b8`, `0x262c67c`
- `GuildDataLogic`: `0x248babc`
- `GuildMember_c`: `0x24d2ce0`
- `GuildRanks_c`: `0x24d2e84`
- `HeapAllocator`: `0x207b944`
- `IOFile`: `0x1e654d4`, `0x1f7b144`
- `IgnoreSystem_t`: `0x24884e0`
- `InfoViewModule_c`: `0x248870c`
- `InputConfig_t`: `0x24882e8`
- `InstanceManager_t`: `0x2488630`
- `ItemData_t`: `0x2488470`
- `ItemInfoCreator_c`: `0x1e65650`
- `LocalVolatileRDBSource`: `0x248bab8`
- `LogoutDialog`: `0x24882a0`
- `Lua::LuaProjectTSW`: `0x24884bc`
- `Lua::LuaRegistryID`: `0x3482afc`
- `Lua::LuabindClassFactoryProject`: `0x24884c4`
- `MassivePvPUpdater_c`: `0x25e5404`
- `MassivePvpHolder_c`: `0x248841c`
- `ModuleController_c`: `0x2488384`
- `MouseTarget`: `0x2488660`
- `N3EngineClientProject`: `0x24883c0`
- `OpenAutomateIF`: `0x248c03c`
- `PhysicsMaterial`: `0x248857c`
- `PhysicsSimulator`: `0x2488568`
- `PhysicsWorld`: `0x2488578`
- `Platform_n::CheetahConstantBuffer_c`: `0x207c53c`, `0x207c540`
- `Platform_n::CheetahDepthStencilTarget_c`: `0x248b41c`, `0x248b420`, `0x248b430`, `0x248b51c`, `0x248b66c`
- `Platform_n::CheetahDevice_c`: `0x248b080`
- `Platform_n::CheetahIndexBuffer_c`: `0x248b638`, `0x248b63c`
- `Platform_n::CheetahRenderTarget2D_c`: `0x247c5a4`, `0x247c5ac`, `0x248604c`, `0x248b434`, `0x248b438`, `0x248b4b4` and 3 more
- `Platform_n::CheetahTexture2D_c`: `0x248b3b0`
- `Platform_n::CheetahTextureCUBE_c`: `0x248b458`
- `Platform_n::CheetahVertexBuffer_c`: `0x248b378`, `0x248b4b0`, `0x248b62c`, `0x248b634`
- `ProcDebugSignals_c`: `0x248bb10`
- `PvPMatchMaking`: `0x24883a4`
- `QuestJournalHub_c`: `0x25e5418`
- `RaidInterface_c`: `0x24883a8`
- `RegionMapWindow_c`: `0x262f584`
- `ResourceManager_c`: `0x24885bc`
- `Scaleform::SysAllocMalloc`: `0x1e125c4`
- `ScaleformModule`: `0x2488728`
- `ScenarioResultsPacket`: `0x248bac0`
- `SceneHelper`: `0x24885b0`
- `ScriptGroupStorage_t`: `0x24884a4`
- `ShaderInclude`: `0x262c374`
- `ShadowFrustum`: `0x248b514`, `0x248b518`
- `SpellGUIIF_c`: `0x24d3c18`
- `SpellItem_t`: `0x24d4128`
- `SurfaceColliderParametersUpdater`: `0x24884c8`
- `TargetDecalManager`: `0x2488684`
- `TargetHighlight`: `0x248867c`
- `TargetTooltip`: `0x2488680`
- `TargetingGuiModules`: `0x248865c`
- `TeamGUIModule_c`: `0x2488718`
- `TextRenderer_c`: `0x25e564c`
- `ToolConnectionAcceptor_t`: `0x24883dc`
- `UserInputNode_c`: `0x25e5544`
- `VoiceControl`: `0x24884d0`
- `WatchDog`: `0x248834c`
- `WindowController_c`: `0x25e5468`
- `WindowsPlatform_c`: `0x24882c8`
- `XMLDataContainer`: `0x34fd78c`
- `asc::ASDynels`: `0x2488750`
- `chatcommands::ChatCommandRegistry`: `0x248bacc`
- `chatcommands::ChatCommandTree`: `0x24883f8`
- `corelogger::SyncLog`: `0x34ac4ec`
- `n3Camera`: `0x24883d8`
- `n3DatabaseHandler_t`: `0x24883d4`
- `snd::CategoryBalancer`: `0x2488608`

## What the map does not show

- An access through a pointer worked out at run time, and the inner parts of an
  object that the code reaches from its first address.
- A pointer whose object the search could not follow, for example through an
  indirect call, is not in the list above.
- 460 places stand in code that belongs to no known function.

The full table, one row per address, is kept outside git (`Ledger\map_globals_20261223T025655Z.tsv`).

Made by `write_globals_page_20261223.py` from `map_globals_20261223.py`.
