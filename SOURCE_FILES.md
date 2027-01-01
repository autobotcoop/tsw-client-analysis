# Source files the program names

`TheSecretWorldDX11.exe` still holds the names of 819 source files and 109 headers. Most stand in error messages that say where an error check is. This page lists them all, for people who want to know how Funcom split up the code, or where a function probably came from.

- **Only the names are in the program**, not the code of the files.
- **The list is not complete.** A file is named only if something in it, such as an error check, uses its name. Many more files surely went into the program.
- **The number behind a name** is how many functions we link to that file, 8,266 in all. [`DATA_MAP.md`](DATA_MAP.md) says how, and how sure it is. No number means none yet.
- **The folders are as the program gives them.** Some names have a full path, others only the last part, so two names here can be the same file. We left out the folders of the computers the program was built on.

## The game's own source files

These are all files that we don't recognize as part of a library. Names ending in `.pb.cc` were written by a tool (Protocol Buffers) from Funcom's message descriptions.

- **No folder given** (283): `AABB.cpp` 1, `acgitemdata.cpp` 2, `acgrandomgenerator.cpp` 1, `actioncamera.cpp` 17, `ActivateBobbingCameraEffectScriptcommand.cpp` 3, `ActivateExplosionCameraEffectScriptcommand.cpp` 3, `adjacency.cpp` 1, `Astargraph.cpp` 1, `AsyncEx.cpp`, `AttackDirectionIF.cpp` 1, `AttackResultIIR.pb.cc` 61, `BaseMaterial.cpp` 1, `behaviorcontrolcenteriir.cpp` 7, `BorderView.cpp` 1, `camera.cpp` 33, `CameraPathScriptCommand.cpp` 3, `CameraTrackScriptCommand.cpp` 3, `camerautils.cpp` 9, `cars.cpp` 1, `CAT2AnimatedSkeleton.cpp` 4, `categorymix.cpp` 1, `ChangeFOVScriptCommand.cpp` 3, `CharacterCreationData.cpp` 1, `CharacterTagTypeBuf.pb.cc` 24, `ChatClient.cpp` 1, `ChatScriptInterpreter.cpp` 1, `ChatWindowController.cpp` 1, `CheetahRoom.cpp` 10, `clientmovetoposscriptcommand.cpp` 3, `clientmovetostaticpointscriptcommand.cpp` 3, `ClientUniverseInterface.cpp` 1, `CollisionTag.cpp` 1, `CommandMessage.pb.cc` 15, `ContainerAddItemIIR.pb.cc` 25, `CoreCharacterIIR.pb.cc` 91, `CoreChatView.cpp` 1, `CoreChatWindow.cpp` 11, `CoreGameChatCommands.cpp` 1, `CoreGameInterface.cpp` 1, `CoreGlobalTeamInfo.cpp` 15, `CoreLua.cpp` 19, `criteria.cpp` 1, `CSIncoming.cpp` 2, `CSPlayerAgentProxy.cpp`, `CustomGovernmentInfo.pb.cc` 16, `CustomGUIData.pb.cc` 21, `DataTableManager.cpp` 4, `Decal.cpp` 1, `definitions.cpp` 31, `dialoguecamera.cpp` 14, `Dispatcher.cpp` 3, `DisplaySystem.cpp` 7, `DistributedValue.cpp` 22, `EmptyMessage.pb.cc` 14, `EndpointID.cpp` 1, `EndpointManager.cpp` 1, `EventProjectResource.cpp` 1, `EventTimer.cpp` 1, `fanaticcommand.cpp` 5, `fanaticiir.cpp` 11, `fcContainers.cpp` 1, `fcstring.cpp` 1, `FidData.pb.cc` 16, `FileSystemSource.cpp` 10, `findpointscriptcommand.cpp` 7, `FindSensorVolumeScriptCommand.cpp` 3, `fmematerial.cpp` 16, `fmemesh.cpp` 38, `FontSystem.cpp` 1, `Framerate.cpp` 1, `FriendListNode.cpp` 1, `FriendsData.pb.cc` 24, `FullCharacterIIR.pb.cc` 22, `gameactioncontainer.cpp` 4, `GameActionData.cpp` 1, `GameActionFactory.cpp` 3, `GameAgentProxy.cpp` 8, `GameCharAgentProjectProxy.cpp` 23, `GameClient.cpp`, `GameCodeDynelIIR.pb.cc` 25, `GameItem.cpp` 2, `GameObjectContainer.cpp` 1, `gametime.cpp` 1, `GameTriggerBuf.pb.cc` 26, `GetGameTimeAndWeatherParameters.cpp` 2, `GetTargetScriptCommand.cpp` 3, `GlobalSignals.cpp`, `GraphicImpl.cpp` 31, `Graphics.cpp` 49, `graphics.dx11.cpp` 1, `GridLayoutNode.cpp` 16, `GroupElementData.pb.cc` 18, `GuildLogQueryResult.pb.cc` 25, `GuildRanks.cpp` 1, `GUIModule.cpp` 1, `HeapAllocator.cpp` 5, `hivedebugiir.cpp` 4, `HoverInfoView.cpp` 1, `HTTPManager.cpp` 20, `ID32.pb.cc` 10, `IdxFileParser.cpp` 22, `IdxOrFmeLoader.cpp` 1, `IgnoreSystem.cpp` 1, `InstanceManager.cpp` 1, `Inventory.pb.cc` 75, `IOBase.cpp` 31, `IOBuffer.cpp` 40, `IOFile.WinBase.cpp` 26, `IOXMLFile.cpp` 1, `itemdata.cpp` 1, `itemgenerator.cpp` 2, `ItemStatUpdate.pb.cc` 15, `job.cpp` 26, `JournalUpdateIIR.pb.cc` 65, `LavaMaterial.cpp` 8, `ldbface.cpp` 36, `LinearAllocator.cpp` 3, `localitysource.cpp` 3, `LocalRDBSource.cpp` 42, `Location.cpp` 1, `LooksPacket.pb.cc` 57, `LootAddItemsIIR.pb.cc` 23, `LootBagIIR.pb.cc` 30, `LoreTreeBuf.pb.cc` 57, `LuabindClassFactory.cpp` 1, `LuaCallbacks.cpp` 2, `LuaLegacy.cpp` 1, `LuaProjectTSW.cpp` 1, `LuaScriptList.pb.cc` 24, `LuaScripts.cpp` 5, `MailMessages.pb.cc` 31, `MaterialParams.cpp` 2, `Math.pb.cc` 24, `MemoryBucket.cpp` 3, `MemoryManager.cpp` 7, `mempool.cpp` 3, `MeshInstance.cpp` 25, `meshutils.cpp` 5, `Message.cpp` 19, `ModelInstance.cpp` 6, `ModifyShieldIIR.pb.cc` 14, `MorphVertexData.cpp` 2, `mouseselection.cpp` 1, `MtlParamBlock.cpp` 1, `MultiGPU.cpp` 1, `n3camera.cpp` 1, `n3command.cpp` 2, `n3dynel.cpp` 36, `n3engine.cpp` 36, `n3engineclient.cpp`, `n3infoitemremote.cpp` 6, `n3playfield.cpp` 62, `n3tilemap.cpp` 1, `n3tilemapsurface.cpp` 4, `n3visualdynel.cpp` 52, `navcell.cpp`, `navcelltree.cpp` 3, `NPCInCombatUpdate.pb.cc` 14, `NPCMapIndicator.pb.cc` 15, `OpenAutomateIF.cpp` 12, `pathfindingdata.cpp` 1, `PerformanceLogging.cpp`, `PerformanceStats.cpp` 4, `PhysicsMaterial.cpp` 1, `PhysicsSimulator.cpp` 12, `PhysicsWorld.cpp` 1, `Platform.cpp` 1, `PlayerAgentProxy.cpp` 25, `PlayerInterface.cpp` 50, `playfield.cpp` 9, `playfieldpathfindingdata.cpp` 19, `PlayfieldProxyData.pb.cc` 15, `Preload.cpp` 14, `Preload.dx11.cpp` 2, `Proxy.cpp` 1, `PtrTarget.cpp` 5, `quest.cpp` 3, `QuestGiverList.pb.cc` 80, `questgoal.cpp` 6, `QuestHolder.cpp` 18, `QuestRewardUpdateIIR.pb.cc` 35, `RacingTracker.cpp` 2, `RaidInfo.cpp` 1, `RaidInterface.cpp` 12, `RawQTWriter.cpp` 1, `RDBAnimSys.cpp` 21, `RDBBuffer.cpp` 2, `RDBGameTrigger.cpp` 1, `RDBHairReplacement.cpp` 3, `RDBLooksPackage.cpp` 1, `RDBLoreTree.cpp` 1, `RDBObject.cpp` 1, `RDBPhysicsCollection.cpp` 1, `RDBPlayfield.cpp` 1, `RDBServerSource.cpp` 1, `RDBSource.cpp` 5, `ReduxDecompression.cpp` 1, `ReferenceCounted.cpp` 3, `Renderable.cpp` 40, `RenderableDebugRender.cpp` 10, `requestdebuginfoiir.cpp` 5, `ResourceBuffer.cpp` 25, `ResourceManager.cpp` 19, `ResourceRequest.cpp` 10, `ResourceUser_t.cpp` 7, `rilist.cpp` 3, `RiverMaterial.cpp` 8, `rungameactionscriptcommand.cpp` 22, `ScenarioOptions.pb.cc` 14, `ScenarioResults.pb.cc` 18, `ScratchMemory.cpp` 4, `script.cpp` 4, `scriptcommandbase.cpp` 5, `scriptcommandeventproxy.cpp` 1, `scriptdata.cpp` 17, `scriptformula.cpp` 5, `scriptformulagetstatstackentry.cpp` 3, `scriptformulaliteralstackentry.cpp`, `scriptgroup.cpp` 11, `scriptgroupcontext.cpp` 83, `scriptgroupholder.cpp` 1, `scriptgroupstorage.cpp` 61, `scriptthreadcontext.cpp` 1, `scriptvariable.cpp` 1, `ScrollBar.cpp` 1, `ScrollView.cpp` 1, `ScryScriptIIR.pb.cc` 27, `SendMessageInternalScriptCommand.cpp` 1, `SendMessageScriptCommand.cpp` 3, `SensorManager.cpp` 1, `SensorVolume.cpp` 3, `SetCameraPathTargetPosition.cpp` 3, `SetCameraTargetScriptCommand.cpp` 3, `setup11.cpp` 9, `ShortcutBarIF.cpp` 1, `SignalSystem.cpp` 13, `simplechar.cpp` 18, `simplecharfullupdateiir.cpp` 6, `SimpleDynelIIR.pb.cc` 16, `sound.cpp` 15, `sound_utils.cpp`, `soundengine.cpp` 112, `soundinterfacemodule.cpp` 17, `soundparametertransition.cpp` 1, `soundresource.cpp` 11, `soundset.cpp` 5, `spawnclientnpcscriptcommand.cpp` 3, `SpellData.cpp` 10, `splinepath.cpp` 8, `SpriteInfo.cpp` 3, `statecache.dx11.cpp` 1, `StaticModel.cpp` 1, `statlist.cpp` 1, `surfacecollider.cpp` 1, `TextureAtlas.cpp` 1, `TinyXmlUtilities.cpp` 4, `Tracer.cpp` 11, `TradepostAgentProjectProxy.cpp` 5, `transitiontable.cpp` 3, `TurnCharacterScriptCommand.cpp` 3, `TurnCharacterToWorldPositionScriptCommand.cpp` 3, `UniverseAgentProxy.cpp` 4, `UniverseInterface.cpp` 1, `UseNormalCameraScriptCommand.cpp` 3, `Util.pb.cc` 28, `utils.cpp` 1, `Variant.cpp` 165, `vehicle.cpp` 63, `vehiclealignment.cpp` 1, `View.cpp` 113, `ViewSurface.cpp` 24, `ViewTextureNode.cpp` 1, `visem.cpp` 1, `VisualBase.cpp` 56, `VisualCatMesh.cpp` 12, `VisualMesh.cpp` 23, `VisualParticleSystem.cpp` 3, `voice_control.cpp` 1, `Window.cpp` 1, `WindowController.cpp` 4, `WindowDockView.cpp` 1, `XMLDataContainer.cpp` 1, `XMLUtils.cpp` 1
- **`..`** (2): `InplaceString.cpp` 1, `String.cpp` 50
- **`..\src`** (1): `MeteredSection.cpp` 8
- **`3DWorldView`** (1): `SetCinematicViewEnabledScriptCommand.cpp` 3
- **`ACGDoorWindow`** (2): `ACGDoorView.cpp` 6, `ACGDoorWindow.cpp` 10
- **`animsys`** (1): `animsys.cpp` 1
- **`AnimSysDebugWindow`** (1): `AnimSysDebugWindow.cpp` 1
- **`Apex`** (1): `UserRenderResourceManager.cpp` 1
- **`BinaryStream`** (2): `BinaryStream.cpp` 7, `BinaryStreamData.cpp` 3
- **`Boost`** (3): `BoostConnection.cpp` 1, `BoostNetClient.cpp` 14, `PacketProtocol.cpp` 1
- **`ChatBubbleGUI`** (1): `ChatBubbleView.cpp` 1
- **`ChatCommands`** (1): `CoreChatCommandRegistry.cpp` 10
- **`ChatCommands\MemoryManagerCommand`** (1): `MemoryManagerDumpCommand.cpp` 1
- **`ChatCommands\TellCommand`** (1): `RegisterTellHookScriptCommand.cpp` 3
- **`ClimbingDynel`** (1): `climbingdynelfullupdateiir.cpp` 3
- **`CommandQueue`** (1): `magiccommand.cpp` 61
- **`CommandQueue\Combat`** (1): `attackutils.cpp` 1
- **`Components`** (4): `BuffListView.cpp` 5, `DockableView.cpp` 1, `DockingController.cpp` 1, `MiniCharListView.cpp` 1
- **`Control`** (1): `ProjectBehaviorControlCenter.cpp` 13
- **`Control\States`** (2): `characterstate_limbo.cpp` 4, `CharacterStateShutdown.cpp` 2
- **`ControlCenter`** (1): `ControlCenterModule.cpp` 1
- **`CoreCallstack`** (1): `Callstack.Win32.cpp` 1
- **`CoreCharacter`** (7): `command.cpp` 2, `CoreCharacter.cpp` 125, `CoreCharacterSignals.cpp` 1, `CoreShortcutBarIF.cpp` 25, `CoreTradeHolder.cpp` 1, `lookat.cpp` 1, `PlayfieldAccessHolder.cpp` 1
- **`CoreCharacter\Combat`** (1): `CoreCombatManager.cpp` 1
- **`CoreCharacter\CommandHolder`** (1): `CoreCommandHolder.cpp` 29
- **`CoreCharacter\CommandQueue`** (1): `TargetAnimationCommand.cpp` 12
- **`CoreCharacter\Data`** (1): `PvPConRating.cpp` 1
- **`CoreCharacter\Facebook`** (1): `FacebookInterface.cpp` 1
- **`CoreCharacter\IIR`** (8): `areaformulaiir.cpp` 5, `chainspelliir.cpp` 5, `characteractioniir.cpp` 1, `CoreCharacterFullUpdateIIR.cpp` 16, `groundeffectiir.cpp` 4, `reactiveiir.cpp` 3, `skilliir.cpp` 5, `threatleveliir.cpp` 3
- **`CoreCharacter\InventorySystem`** (3): `CoreItemHolder.cpp` 90, `CoreItemInfoCreator.cpp` 97, `InventoryGame.cpp` 2
- **`CoreCharacter\Magic`** (2): `RemoveBuffScriptCommand.cpp` 3, `Spellbook.cpp` 1
- **`CoreCharacter\Pets`** (2): `basepet.cpp` 1, `petholder.cpp` 5
- **`CoreCharacter\ScriptCommands`** (25): `bccemotescriptcommand.cpp` 6, `clientbccactionscriptcommand.cpp` 6, `controlcharacter.cpp` 3, `FindCharByNameScriptCommand.cpp` 3, `GetAllMorphValuesScriptCommand.cpp` 3, `GetMorphValueScriptCommand.cpp` 3, `GetStatScriptCommand.cpp` 3, `isaclientscriptcommand.cpp` 3, `isalivescriptcommand.cpp` 3, `isannpcscriptcommand.cpp` 3, `isaplayerscriptcommand.cpp` 3, `IsCharacterInPlayfieldScriptCommand.cpp` 3, `IsInStateScriptCommand.cpp` 3, `IsMorphValueNameLegalScriptCommand.cpp` 3, `IsNicknameLegalScriptCommand.cpp` 3, `LookAtScriptCommand.cpp` 3, `PlayActionAnimScriptCommand.cpp` 3, `SetMorphValueScriptCommand.cpp` 3, `setstatscriptcommand.cpp` 7, `ShowFIFOMessageScriptCommand.cpp` 3, `ShowSubtitleScriptCommand.cpp` 3, `statcheckintervalscriptcommand.cpp` 3, `statcheckscriptcommand.cpp` 2, `TagCharacterForCinematicScriptCommand.cpp` 3, `TrackScriptCommand.cpp` 3
- **`CoreDebug`** (4): `dbConfig.cpp` 1, `Error.Windows.cpp` 5, `fcAssert.cpp` 14, `Watchdog.cpp` 1
- **`CoreTask`** (1): `JobManager.cpp` 5
- **`Data`** (4): `BCTCombo.cpp` 1, `RDBPlayfieldSensorVolumesData.cpp` 10, `RDBStatels.cpp` 3, `RDBTeleportLocations.cpp` 3
- **`Debug`** (2): `npcdebugmanageriir.cpp` 5, `playfielddebugmanageriir.cpp` 5
- **`Destructible`** (1): `destructiblefullupdateiir.cpp` 4
- **`Door`** (1): `CoreDoorFullUpdateIIR.cpp` 4
- **`DPP`** (1): `Generator.cpp` 3
- **`Effects`** (2): `ColorTrail.cpp` 11, `ScreenBlood.cpp` 1
- **`Endpoints`** (2): `GameCharAgentProxy.cpp`, `TradepostAgentProxy.cpp` 17
- **`Engine`** (1): `N3EngineClientProject.cpp` 45
- **`enginecode\corelibraries\corememorymanager`** (1): `MemoryManager.Win32.cpp` 5
- **`EngineCode\CoreLibraries\CoreRendering`** (2): `Environment.cpp` 18, `jobmanager.cpp` 2
- **`enginecode\corelibraries\corerendering\DebugRender`** (2): `DebugRender.cpp` 17, `DebugRender.dx11.cpp` 1
- **`enginecode\corelibraries\corerendering\environment`** (4): `EnvironmentArea.cpp` 12, `EnvironmentData.cpp` 9, `EnvironmentEvent.cpp` 2, `EnvironmentManager.cpp` 13
- **`enginecode\corelibraries\corerendering\environment\SkyDome`** (2): `SkyDome.cpp` 3, `SkyDomeParams.cpp`
- **`enginecode\corelibraries\corerendering\environment\SkyPlane`** (1): `SkyPlane.cpp`
- **`enginecode\corelibraries\corerendering\environment\Weather`** (4): `Lightning.cpp` 3, `RainSnow.cpp` 9, `RainSnowSettings.cpp` 3, `WaterSplash.cpp` 7
- **`enginecode\corelibraries\corerendering\ground`** (4): `Ground.cpp` 7, `GroundChunk.cpp` 12, `GroundChunkResource.cpp` 6, `GroundQuadTreeNode.cpp` 8
- **`enginecode\corelibraries\corerendering\gui`** (1): `GuiDXUTWrapper.cpp` 2
- **`enginecode\corelibraries\corerendering\rdbwrappers`** (14): `decompress.cpp` 1, `OldTextureLoader.cpp` 1, `PNGTextureLoader.cpp` 3, `RDBCAT2Skeleton.cpp` 3, `RDBEnvArea.cpp` 4, `RDBEnvParams.cpp` 10, `RDBGroundHeightmap.cpp` 1, `RDBMesh.cpp` 1, `RDBModelIDX.cpp` 13, `RDBParticleSystem.cpp` 3, `RDBPointLightSet.cpp` 4, `RDBRainSnowMask.cpp` 2, `RDBTexture.cpp` 14, `TextureLoader.cpp` 24
- **`enginecode\corelibraries\corerendering\shadermanager\dx11`** (1): `ShaderManager.dx11.cpp` 3
- **`enginecode\corelibraries\corerendering\water`** (3): `waterplane.cpp` 27, `WaveEmitter.cpp` 29, `WaveEquationSolver.cpp` 7
- **`enginecode\corelibraries\coretech\coretask`** (1): `JobManagerInternal.TBB.cpp` 1
- **`Environment`** (2): `EnvironmentEffect.cpp` 43, `EnvironmentParams.cpp` 1
- **`ErrorHandling`** (1): `ExceptionHandler.cpp` 1
- **`factory`** (1): `acginstanceplayfieldfactory.cpp` 3
- **`FadeGUI`** (1): `FadeGameWindowScriptCommand.cpp` 3
- **`FAOGen`** (1): `FAOGen.cpp` 14
- **`FlowControl`** (2): `FlowControl.cpp` 43, `LogoutDialog.cpp` 1
- **`Framework`** (3): `ChatCommandTree.cpp` 64, `CommandNode.cpp` 40, `GroupNode.cpp` 16
- **`GameActions`** (2): `LockMetalineGameAction.cpp` 2, `ModifyGameActionGameAction.cpp` 3
- **`GameCodeDynel`** (5): `GameCodeDynel.cpp` 37, `GameCodeDynelFullUpdateIIR.cpp` 8, `GetDistanceBetweenScriptCommand.cpp` 3, `SetBaseAnimScriptCommand.cpp` 3, `StartParticleEffectScriptCommand.cpp` 3
- **`GameCodeDynel\Effects`** (9): `EffectHolder.cpp` 2, `EffectManager.cpp` 1, `RunningEffectPackage.cpp` 1, `RunningEffectTimeline.cpp` 3, `SetEffectTargetScriptCommand.cpp` 3, `StartEffectPackageScriptCommand.cpp` 5, `StopEffectPackageScriptCommand.cpp` 3, `TimelineDialogueLine.cpp` 1, `TimelineSound.cpp` 1
- **`GameplayPreview`** (1): `GameplayPreview.cpp` 1
- **`GameTweaks`** (1): `RDBGameTweaks.cpp` 1
- **`GearManager`** (1): `GearManagerLink.cpp` 1
- **`Grass`** (4): `GrassMesh.cpp` 36, `GrassMeshSWP.cpp` 5, `GrassRegion.cpp` 18, `GrassSettings.cpp` 2
- **`GUI`** (4): `GuiAtlas.cpp` 22, `guirenderer.PL.cpp` 1, `MapWaypointHandler.cpp` 26, `PrefsController.cpp` 6
- **`GUI\DataLogic`** (1): `GuildDataLogic.cpp` 1
- **`Hardware`** (1): `AdapterCapabilities.cpp` 3
- **`IIR`** (6): `knubotclosechatwindowiir.cpp` 1, `movetaskiir.cpp` 4, `n3playfieldfullupdateiir.cpp` 13, `n3teleportiir.cpp` 5, `playfieldFIIR.cpp` 6, `questfullupdateiir.cpp` 5
- **`Initialization`** (5): `CommonStates.cpp` 7, `DynamicMemory.cpp` 1, `GlobalRenderTarget.cpp` 29, `InitializeCheetah.cpp` 4, `RenderTargetPool.cpp` 7
- **`Input`** (3): `CoreHotkeyDispatcher.cpp` 4, `InputConfig.cpp` 3, `TabletDevice.cpp` 24
- **`InventoryGUI`** (1): `ItemInfoView.cpp` 1
- **`InventorySystem`** (1): `TokenHolder.cpp` 3
- **`Launcher`** (1): `LauncherWindow.cpp` 1
- **`Leaves`** (1): `LeavesParameters.cpp` 1
- **`Lighting`** (1): `Lighting.cpp`
- **`Lights`** (5): `LightManager.cpp` 11, `LocalLight.cpp` 1, `PointLight.cpp` 10, `RectAreaLight.cpp` 5, `SpotLight.cpp` 14
- **`LODing`** (2): `LodScene.cpp` 5, `MeshStreamer.cpp` 10
- **`Lootbag`** (2): `CoreLootBag.cpp` 1, `lootbagfullupdateiir.cpp` 7
- **`MainMenu`** (1): `OptionsView.cpp` 1
- **`MapGUI`** (5): `CreateWaypointScriptCommand.cpp` 3, `DeleteWaypointScriptCommand.cpp` 3, `MoveWaypointScriptCommand.cpp` 3, `RegionMapRenderer.cpp` 1, `RMWaypoint.cpp` 7
- **`MinigameGUI`** (1): `PvPMatchBuildupView.cpp` 1
- **`Misc`** (1): `ItemInfoCreator.cpp` 10
- **`ModuleControl`** (1): `GUIModuleActivator.cpp` 1
- **`Movement`** (1): `projectvehicle.cpp` 7
- **`MoveTasks`** (1): `PathMoveTask.cpp` 14
- **`OnlinePreferences`** (1): `OnlinePreferencesFileBuffer.cpp` 1
- **`OptionPanel`** (1): `MiscOptionsMonitor.cpp` 1
- **`Particles`** (5): `dissolvingparticles.cpp` 1, `particleemitter.cpp` 4, `particlemesh.cpp` 1, `particlesystem.cpp` 27, `particleutils.cpp` 1
- **`Platform\Common`** (1): `DeviceCommon.cpp`
- **`Platform\d3d11`** (1): `TypeConversion.cpp` 4
- **`Platform\d3d11\Buffers`** (2): `Indexbuffers.cpp` 2, `VertexBuffers.cpp` 3
- **`Platform\d3d11\Device`** (3): `Device.cpp`, `RenderContext.cpp` 2, `ResourceFactory.cpp` 11
- **`Platform\d3d11\Textures`** (1): `RenderTarget.cpp` 1
- **`Platform\PushBuffer`** (2): `PushBuffer.PL.cpp` 2, `PushBufferBase.cpp` 1
- **`Platform\VertexFormat`** (2): `VertexFormat.cpp` 80, `VertexFormat.dx11.cpp` 18
- **`PostProcessFramework`** (6): `IDString.cpp` 1, `PostProcessManager.cpp` 2, `RenderObjectList.cpp` 8, `RenderOperator.cpp` 1, `RenderPipeline_Presets.cpp` 3, `RenderSurface.cpp` 10
- **`ProcDebugWindow`** (1): `ProcDebugWindowSignals.cpp`
- **`RDBWrappers`** (2): `RDBDecalProjector.cpp` 3, `RDBMorphFile.cpp` 4
- **`Reflection`** (3): `paperdoll.cpp`, `ReflectionContext.cpp` 3, `ReflectionReaderXML.cpp` 6
- **`SandBox`** (2): `matchingruleset.cpp` 1, `modelconstraints.cpp` 5
- **`Scaleform`** (10): `ASDialogue.cpp` 1, `ASGroupFinder.cpp` 1, `ASLore.cpp` 1, `ASQuests.cpp` 1, `ASScenarioInterface.cpp` 1, `ASTextGame.cpp` 1, `FlashClipManager.cpp` 1, `FlashFile.cpp` 20, `ScaleformBrowserImage.cpp` 1, `ScaleformModule.cpp` 10
- **`Scaleform\ASClasses`** (3): `ASDynels.cpp` 1, `ASEscapeStack.cpp` 1, `ASWeakPtr.cpp` 1
- **`Scaleform\Browser`** (1): `ASBrowser.cpp` 1
- **`ScriptCommands`** (75): `addtolistscriptcommand.cpp` 3, `breakscriptcommand.cpp` 4, `cacheresourcescriptcommand.cpp` 3, `CheckBoolScriptcommand.cpp` 3, `clearlistscriptcommand.cpp` 3, `createguiscriptcommand.cpp` 3, `dbprintfscriptcommand.cpp` 3, `DestroyGUIScriptCommand.cpp` 3, `enablechatscriptcommand.cpp` 3, `endcomplextestscriptcommand.cpp` 3, `exitscriptcommand.cpp` 3, `ExitWithErrorScriptCommand.cpp` 3, `FanaticCommandScriptCommand.cpp` 3, `FindPersistentIntegerScriptCommand.cpp` 3, `ForEachIntegerArrayEntryScriptCommand.cpp` 3, `ForEachObjectArrayEntryScriptCommand.cpp` 3, `foreachscriptcommand.cpp` 9, `ForEachStringTableEntryScriptCommand.cpp` 3, `ForkScriptCommand.cpp` 3, `forntimesscriptcommand.cpp` 3, `GetDistributedValueScriptCommand.cpp` 3, `GetFromListScriptCommand.cpp` 3, `GetIntegerArrayEntryScriptCommand.cpp` 3, `getldbstringscriptcommand.cpp` 3, `GetObjectArrayEntryScriptCommand.cpp` 7, `GetStringTableEntryScriptCommand.cpp` 3, `GetWorldStatCommand.cpp` 3, `IfScriptCommand.cpp` 3, `incrementvariablescriptcommand.cpp` 3, `isinlistscriptcommand.cpp` 3, `isinsubstatescriptcommand.cpp` 3, `IsPlayingScriptCommand.cpp` 3, `issameobjectscriptcommand.cpp` 3, `IsScriptRunningCommand.cpp` 3, `IsSoundSystemOn.cpp` 3, `joinscriptcommand.cpp` 4, `LuaScriptCommand.cpp` 4, `oneventscriptcommand.cpp` 6, `OpenUrlScriptCommand.cpp` 3, `PauseSoundScriptCommand.cpp` 3, `PlayMusicCueScriptCommand.cpp` 3, `PlaySoundEventScriptCommand.cpp` 3, `PlaySoundScriptCommand.cpp` 4, `PlayStockPhraseScriptCommand.cpp` 6, `PlayVoiceScriptCommand.cpp` 3, `prunelistscriptcommand.cpp` 7, `randombranchscriptcommand.cpp` 3, `removefromlistscriptcommand.cpp` 3, `runscriptscriptcommand.cpp` 5, `SetBoolScriptcommand.cpp` 3, `SetDistributedValueScriptCommand.cpp` 3, `SetEAXScriptCommand.cpp` 3, `setfloatvariablescriptcommand.cpp` 3, `SetIntegerArrayEntryScriptCommand.cpp` 3, `setintegervariablescriptcommand.cpp` 3, `SetMusicParameterScriptCommand.cpp` 3, `SetObjectArrayEntryScriptCommand.cpp` 3, `SetObjectArrayVariableScriptCommand.cpp` 3, `setobjectlistvariablescriptcommand.cpp` 3, `setobjectvariablescriptcommand.cpp` 3, `SetPersistentIntegerScriptCommand.cpp` 3, `SetSoundEventParameterScriptCommand.cpp` 3, `SetSoundEventPropertyScriptCommand.cpp` 3, `SetSoundParameterScriptCommand.cpp` 3, `SetStringTableEntryScriptCommand.cpp` 3, `setstringvariablescriptcommand.cpp` 3, `SignalAudioEventScriptCommand.cpp` 3, `startcomplextestscriptcommand.cpp` 3, `startscriptcommand.cpp` 3, `StopMusicCueScriptCommand.cpp` 3, `StopSoundEventScriptCommand.cpp` 3, `StopSoundScriptCommand.cpp` 3, `SwitchScriptCommand.cpp` 3, `testreportscriptcommand.cpp` 3, `waitnsecondsscriptcommand.cpp` 3
- **`scriptcommands\Gui`** (9): `FadeWindowScriptCommand.cpp` 3, `GetGUIWidgetTextScriptCommand.cpp` 3, `GUIExistsScriptCommand.cpp` 3, `MessageBoxScriptCommand.cpp` 4, `OptionsBoxScriptCommand.cpp` 3, `SetButtonStateScriptCommand.cpp` 3, `SetGUIObjectReferenceScriptCommand.cpp` 8, `SetGUIWidgetEnabledScriptCommand.cpp` 3, `SetGUIWidgetTextScriptCommand.cpp` 3
- **`scriptcommands\StringProcessing`** (1): `SplitStringToStringTableScriptCommand.cpp` 3
- **`ShaderManager`** (5): `ShaderInclude.cpp` 1, `ShaderManager.cpp` 28, `ShaderManagerUtils.cpp` 1, `ShaderObject.cpp` 1, `ShaderPermutationMap.cpp` 7
- **`Shaders`** (11): `ColorTrailShader.cpp` 1, `DepthPrepassShader.cpp` 3, `GrassShader.cpp` 8, `GUI3DShader.cpp` 6, `ModelColorPassShader.cpp` 1, `ModelDepthPassShader.cpp` 5, `ModelRenderInfo.cpp` 1, `ReflectiveSurfaceShader.cpp` 4, `RiverShader.cpp`, `SkyPlaneStaticShader.cpp`, `StaticPlanesShader.cpp`
- **`Shadows`** (3): `OcclusionQuery.cpp` 6, `ShadowmapsPool.cpp`, `ShadowmapsPool.PL.cpp` 1
- **`Shadows\Refactor`** (3): `ASM.cpp` 34, `DynamicShadowMap.cpp` 3, `RoughShadowMap.cpp` 4
- **`SimpleDynel`** (2): `simpledynelfullupdateiir.cpp` 8, `simpledynelvisualchangeiir.cpp` 7
- **`SSAO`** (1): `ssao.cpp` 12
- **`Stats`** (1): `ProjectStats.cpp` 1
- **`SurfaceReflections`** (2): `ReflectionManager.cpp` 1, `UmbraReflectionRenderingCallback.cpp` 1
- **`Targeting`** (1): `CoreTargeting.cpp`
- **`TeamGUI`** (2): `OfferItemView.cpp` 1, `TeamGUIModule.cpp`
- **`Texture`** (1): `TextureManager.cpp` 23
- **`Texture\Loaders`** (4): `D3DX11TextureLoader.dx11.cpp` 4, `FCTXTextureLoader.cpp` 7, `FCTXTextureLoader.dx11.cpp` 3, `TGATextureLoader.dx11.cpp` 3
- **`Texture\Substance`** (2): `SubstanceManager.cpp` 1, `SubstanceResource.cpp` 8
- **`TextView`** (2): `HTMLParser.cpp` 6, `TextView.cpp` 32
- **`Thread`** (8): `DeferredAccess.cpp` 1, `DeferredCommandBuffer.cpp`, `DeferredDecal.cpp` 2, `DeferredGrassForceEmitter.cpp` 2, `DeferredGround.cpp` 2, `DeferredLight.cpp` 1, `DeferredSettings.cpp` 10, `DeferredWaveEmitter.cpp` 2
- **`ThreatMeter`** (1): `threatmeterdataiir.cpp` 6
- **`Tombstone`** (1): `tombstonefullupdateiir.cpp` 4
- **`Utils`** (2): `GuiTextureUtils.cpp` 3, `IOAtomicFile.cpp` 22
- **`Visibility`** (2): `Umbra15Wrapper.cpp` 16, `VisibilitySystem.cpp` 14
- **`Water`** (1): `water.PL.cpp` 1

## The game's own headers

- **`enginecode\coregamelibraries\coregamecamera`** (1): `camera.h`
- **`EngineCode\CoreGameLibraries\CoreGameDataTable`** (1): `DataTable.h`
- **`EngineCode\CoreGameLibraries\CoreGameEngine`** (2): `RDBCharacterTagTypes.h`, `RDBCollisionTagMap.h`
- **`enginecode\coregamelibraries\coregameframework\acg`** (1): `acgitem.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\Chat`** (1): `CoreChatGUIModule.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\ChatCommand\Framework`** (2): `ListParameterNode.h`, `ParameterNode.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\Dynel\CoreCharacter`** (3): `command.h`, `CoreCharacterSignals.h`, `lookat.h`
- **`enginecode\coregamelibraries\coregameframework\dynel\gamecodedynel\effects`** (1): `EffectTimeline.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\GameActions`** (1): `GameActionStats.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\Playfield\Data`** (2): `PlayfieldClimbingArea.h`, `Territory.h`
- **`EngineCode\CoreGameLibraries\CoreGameFramework\Targeting`** (1): `CoreTargeting.h`
- **`EngineCode\CoreGameLibraries\CoreGameLua`** (3): `LuabindClassFactory.h`, `LuaEnum.h`, `LuaProject.h`
- **`EngineCode\CoreGameLibraries\CoreGameMovement`** (1): `playermovedata.h`
- **`EngineCode\CoreGameLibraries\CoreGameMovement\MoveTasks`** (1): `ListMoveTask.h`
- **`EngineCode\CoreGameLibraries\CoreGameUtils`** (1): `IgnoreSystem.h`
- **`EngineCode\CoreLibraries\CoreContainers`** (7): `binaryheap.h`, `fcInplaceVector.h`, `fcIterator.h`, `fcPODVector.h`, `fcVector.h`, `loosequadtree.h`, `StaticVector.h`
- **`EngineCode\CoreLibraries\CoreGUIToolkit`** (3): `Browser.h`, `GUIModule.h`, `View.h`
- **`EngineCode\CoreLibraries\CoreGUIToolkit\Scaleform`** (1): `ActionScriptObject.h`
- **`EngineCode\CoreLibraries\CoreGUIToolkit\Scaleform\ASClasses`** (1): `ASEscapeStack.h`
- **`EngineCode\CoreLibraries\CoreLua`** (1): `CoreLuaUtil.h`
- **`EngineCode\CoreLibraries\CoreMath`** (1): `Range.h`
- **`EngineCode\CoreLibraries\CoreNetwork`** (1): `IORouter.h`
- **`EngineCode\CoreLibraries\CorePathfinding`** (1): `Astargraph.h`
- **`EngineCode\CoreLibraries\CorePtr`** (2): `Ptr.h`, `PtrTarget.h`
- **`EngineCode\CoreLibraries\CoreRendering`** (11): `adjacency.h`, `BitFlags.h`, `BitKey.h`, `CAT2Track.h`, `graphics.dx11.inl`, `IdxFileParser.h`, `ModelInstance.h`, `Preload.h`, `RenderGroup.h`, `rilist.h`, `waterplane.h`
- **`enginecode\corelibraries\corerendering\environment`** (1): `EnvironmentManager.h`
- **`enginecode\corelibraries\corerendering\gui`** (1): `DXUTStripped.h`
- **`EngineCode\CoreLibraries\CoreRendering\Hacks`** (1): `OldTextureLoader.h`
- **`EngineCode\CoreLibraries\CoreRendering\Loding`** (2): `BinaryHeapRange.h`, `LodScene.h`
- **`enginecode\corelibraries\corerendering\particles`** (1): `particleutils.h`
- **`EngineCode\CoreLibraries\CoreRendering\Platform\d3d11\Buffers`** (2): `Indexbuffers.h`, `VertexBuffers.h`
- **`EngineCode\CoreLibraries\CoreRendering\Platform\d3d11\Queries`** (1): `Queries.h`
- **`enginecode\corelibraries\corerendering\platform\pushbuffer`** (1): `ConstantDataCollector.h`
- **`EngineCode\CoreLibraries\CoreRendering\Platform\VertexFormat`** (1): `VertexFormat.h`
- **`EngineCode\CoreLibraries\CoreRendering\PostProcessFramework`** (2): `PostProcessCallbacks.h`, `Render.Lua.h`
- **`enginecode\corelibraries\corerendering\randyinterface`** (1): `VisualBase.h`
- **`enginecode\corelibraries\corerendering\shadermanager`** (1): `ShaderMacroBlock.h`
- **`enginecode\corelibraries\corerendering\shadows\refactor`** (1): `OBB.h`
- **`EngineCode\CoreLibraries\CoreRendering\Thread`** (1): `DeferredSettings.h`
- **`EngineCode\CoreLibraries\CoreRendering\Water`** (2): `Atlas.h`, `ptr_set.h`
- **`EngineCode\CoreLibraries\CoreResourceManager`** (1): `RDBAsyncLoader.h`
- **`enginecode\corelibraries\coreresourcemanager\utils`** (2): `IOAtomicFile-inl.h`, `IOAtomicFile.h`
- **`EngineCode\CoreLibraries\CoreRPC`** (1): `EndpointManager.h`
- **`EngineCode\CoreLibraries\CoreSignals`** (3): `SignalBase.h`, `SigWeakPtr.h`, `VFConnector.h`
- **`EngineCode\CoreLibraries\CoreSound`** (1): `soundengine.h`
- **`EngineCode\CoreLibraries\CoreString`** (1): `String.h`
- **`EngineCode\CoreLibraries\CoreTimers`** (1): `StopWatch.h`
- **`EngineCode\CoreLibraries\CoreUtils`** (5): `Collector.h`, `CoreInstanceManager.h`, `fastwire.h`, `FSM.h`, `Message.h`
- **`EngineCode\CoreLibraries\CoreUtils\Reflection`** (2): `ReflectionSetter.h`, `ReflectionVisitor.h`
- **`tswcode\gui\components`** (1): `DockingController.h`

## Libraries

### Boost

- **`boost-1.42.0\include\boost\dynamic_bitset`** (1): `dynamic_bitset.hpp`
- **`boost-1.42.0\include\boost\smart_ptr`** (1): `scoped_ptr.hpp`

### FMOD

- **`..\..\lib\sfx\foreverb`** (1): `aSfxDsp.cpp` 18
- **`..\..\src`** (45): `fmod.cpp` 1, `fmod_async.cpp` 10, `fmod_channelgroupi.cpp` 2, `fmod_channelpool.cpp` 2, `fmod_codec.cpp` 7, `fmod_codec_fsb.cpp` 10, `fmod_codec_oggvorbis.cpp` 18, `fmod_codec_wav.cpp` 2, `fmod_codec_wav_riff.cpp` 1, `fmod_downmix_myears.cpp` 25, `fmod_dsp_chorus.cpp` 2, `fmod_dsp_codec.cpp` 2, `fmod_dsp_connectionpool.cpp` 6, `fmod_dsp_delay.cpp` 12, `fmod_dsp_echo.cpp` 4, `fmod_dsp_flange.cpp` 12, `fmod_dsp_itecho.cpp` 4, `fmod_dsp_pitchshift.cpp` 13, `fmod_dsp_resampler.cpp` 9, `fmod_dspi.cpp` 43, `fmod_file.cpp` 22, `fmod_file_net.cpp` 9, `fmod_historybuffer_pool.cpp` 6, `fmod_memory.cpp` 7, `fmod_metadata.cpp` 10, `fmod_output.cpp` 6, `fmod_output_emulated.cpp` 2, `fmod_output_nosound.cpp` 8, `fmod_output_nosound_nrt.cpp` 7, `fmod_output_software.cpp` 7, `fmod_plugin.cpp` 1, `fmod_pluginfactory.cpp` 13, `fmod_profile.cpp` 14, `fmod_profile_channel.cpp` 3, `fmod_profile_codec.cpp` 3, `fmod_profile_cpu.cpp` 3, `fmod_profile_dsp.cpp` 10, `fmod_reverbi.cpp` 4, `fmod_sample_software.cpp` 9, `fmod_soundgroupi.cpp` 1, `fmod_soundi.cpp` 62, `fmod_speakerlevels_pool.cpp` 3, `fmod_string.cpp` 1, `fmod_systemi.cpp` 31, `fmod_thread.cpp` 1
- **`..\src`** (30): `fmod_buckethash.cpp` 8, `fmod_compositionconditions.cpp` 19, `fmod_compositioncore.cpp` 82, `fmod_compositionentities.cpp`, `fmod_eventcategoryi.cpp` 4, `fmod_eventenvelope.cpp` 5, `fmod_eventgroupi.cpp` 35, `fmod_eventi.cpp` 62, `fmod_eventimpl_complex.cpp` 69, `fmod_eventimpl_simple.cpp` 43, `fmod_eventinstancepool.cpp` 11, `fmod_eventlayer.cpp` 1, `fmod_eventparameteri.cpp` 33, `fmod_eventprojecti.cpp` 36, `fmod_eventqueue.cpp` 44, `fmod_eventreverb.cpp` 18, `fmod_eventsound.cpp` 25, `fmod_eventsystemi.cpp` 115, `fmod_eventuserproperty.cpp` 2, `fmod_musicengine.cpp` 72, `fmod_musicsystemi.cpp` 39, `fmod_os_misc.cpp` 2, `fmod_output_asio.cpp` 16, `fmod_output_dsound.cpp` 6, `fmod_output_wasapi.cpp` 29, `fmod_output_winmm.cpp` 17, `fmod_segmentplayer.cpp` 3, `fmod_simplemempool.cpp` 18, `fmod_soundbank.cpp` 36, `fmod_sounddef.cpp` 26
- **`..\src\asio`** (1): `asiolist.cpp` 2
- **`FMOD Ex\4.36.04\src`** (1): `fmod_autocleanup.h`
- **`fmod ex\4.36.04\tools\fmod_event\src`** (2): `fmod_compositioncore.h`, `fmod_eventprojecti.h`

### Mhook

- **`..\disasm-lib`** (2): `disasm.c`, `disasm_x86.c`

### NVIDIA texture tools

- **`..\..\src\nvcore`** (2): `StdStream.h`, `StrLib.h`

### Other libraries

- **`.`** (8): `CompressRGB.cpp` 1, `DirectDrawSurface.cpp` 1, `Filter.cpp` 1, `FloatImage.cpp` 12, `InputOptions.cpp` 8, `NormalMap.cpp` 3, `OutputOptions.cpp` 1, `Quantize.cpp` 3
- **`enginecode\corelibraries\coreio\TinyXml`** (1): `tinyxml.cpp` 66
- **`enginecode\corelibraries\corerendering\gui`** (2): `DXUTgui.cpp` 105, `dxutguisupport.cpp` 1
- **`src`** (1): `ddsheader.c` 1

### PhysX

- **`..\..\PhysXExtensions\src`** (10): `ExtD6Joint.cpp` 3, `ExtDistanceJoint.cpp` 1, `ExtFixedJoint.cpp` 1, `ExtJoint.cpp` 1, `ExtJointRepXExtensions.cpp` 6, `ExtPrismaticJoint.cpp` 1, `ExtPxStringTable.cpp` 2, `ExtRevoluteJoint.cpp` 1, `ExtRigidBodyExt.cpp` 12, `ExtSphericalJoint.cpp` 1
- **`..\..\RepX\src`** (2): `RepX.cpp` 56, `RepXCoreExtensions.cpp` 58
- **`physx\3.2\Source\foundation\include`** (3): `PsArray.h`, `PsHashInternals.h`, `PsSortInternals.h`
- **`physx\3.2\source\physxextensions\src`** (5): `ExtDistanceJoint.h`, `ExtFixedJoint.h`, `ExtPrismaticJoint.h`, `ExtRevoluteJoint.h`, `ExtSphericalJoint.h`
- **`physx\3.2\source\repx\src`** (3): `MemoryPool.h`, `RepXVisitorReader.h`, `RepXVisitorWriter.h`

### Protocol Buffers

- **`..\src\google\protobuf`** (12): `descriptor.cc` 49, `descriptor.pb.cc`, `descriptor_database.cc` 13, `dynamic_message.cc` 6, `extension_set.cc` 72, `extension_set_heavy.cc` 9, `generated_message_reflection.cc` 105, `message.cc` 36, `message_lite.cc` 7, `reflection_ops.cc` 1, `text_format.cc` 27, `wire_format.cc` 1
- **`..\src\google\protobuf\io`** (3): `coded_stream.cc` 25, `tokenizer.cc` 4, `zero_copy_stream_impl_lite.cc` 14
- **`..\src\google\protobuf\stubs`** (3): `common.cc` 1, `strutil.cc` 13, `substitute.cc` 1

### RSA code

- **`..\..\lib\rsa`** (1): `mpuint.cpp` 2

### Threading Building Blocks

- **`tbb\tbb30_221oss\src\rml\client`** (1): `rml_factory.h`

### curl

- **`..\lib`** (1): `ssluse.c` 1

### luabind

- **`lua\luabind-0.9.1-funcom\luabind\detail`** (2): `debug.hpp`, `inheritance.hpp`
- **`src`** (6): `class.cpp`, `class_registry.cpp`, `class_rep.cpp`, `create_class.cpp`, `scope.cpp`, `weak_ref.cpp`
