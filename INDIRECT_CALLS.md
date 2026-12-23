# Indirect calls: the main global objects and Direct3D 11

Many calls in the client do not name the function they reach. They go through a table of an
object (a virtual call), so the reader has to know what the object is. This page lists what is
known about them. All of it is **static reading** of `TheSecretWorldDX11.exe`; no run of the
client has confirmed it.

How to read it: **Read** means the instructions that make or store the object were read.
**Counted** means a script counted it over the whole program. **Interpretation** means our best
explanation, which may be wrong.

## How many there are (counted)

The program has 69,759 indirect calls, and 48,137 of them are virtual calls that the scripts
could follow. For 45,618 of these the object is in the usual register; it comes from:

| Where the object comes from | Calls |
|---|---|
| the stack or an argument | 14,522 |
| a member of another object | 10,697 |
| a global place | 7,380 |
| one of two or more values | 3,999 |
| a register at the start of the function | 2,778 |
| the result of another call | 2,626 |
| the function's own object | 1,452 |
| a member of the function's own object | 575 |
| something else, or a fixed address | 1,589 |

## The ten global objects with the most calls

Together 6,086 calls. For 5,646 of them there is one possible target in the client, 325 go to
Direct3D, 90 have two targets, and 25 have several.

| Address | What it holds | Calls | Basis |
|---|---|---|---|
| `0x1dd30d4` | the global memory heap of the Scaleform library | 3,922 | read; no type information |
| `0x24883c0` | `N3EngineClientProject`, the engine object of the client | 1,315 | read, RTTI |
| `0x2488844` | `ID3D11DeviceContext`, the immediate context | 264 | read, import and header |
| `0x25e5468` | `WindowController_c` | 180 | read, RTTI |
| `0x1a98954` | the service object of the DPVS part, `DPVS::LibraryDefs::Services` | 95 | read, RTTI |
| `0x1a98178` | the service object of Umbra; the client puts its own `UmbraTraceServices` there | 94 | read, RTTI |
| `0x207b944` | `HeapAllocator` | 92 | read, RTTI |
| `0x2488840` | `ID3D11Device` | 61 | read, import and header |
| `0x2488394` | `CameraFactoryProject` | 32 | read, RTTI |
| `0x2488388` | `ClientTargetingModule` | 31 | read, RTTI |

- **Scaleform heap.** Five functions take nearly all calls: free a block (`0x11ae0c0`, 2,550),
  take a new block (`0x11ad890`, 829), take one in the heap of a given block (`0x11ade70`,
  328), change the size of a block (`0x11ae1d0`, 119), and give the heap of a block
  (`0x11ae390`, 79).
- **Engine object.** 1,144 of its calls go to one function, `0x515c80`.
- **WindowController_c.** All 180 calls go to `0x402850`, which only reports a failed check of
  a reference counter. They are not the working use of the window controller.
- **Umbra and DPVS**, the library that leaves out what is hidden. The two most used functions
  of the client's Umbra services enter and leave a critical section (87 of the 94 calls). The
  DPVS part seems never to be started: the only caller of its start function skips it with the
  argument that the client passes.

## Direct3D 11

`0xc27f50` calls `D3D11CreateDevice` at `0xc280b3`. It passes `0x2488840` as the place for the
device and `0x2488844` as the place for the immediate context. Both cells are cleared again
when the device is given up. The code behind these calls is in the system's `d3d11.dll`. The
method names come from the order of the methods in the public header `d3d11.h` (Windows SDK
7.1).

### How the renderer sets its state (read)

Most methods that set a state are called at one or two places only; the constant buffers
are the main exception. For the rest, the client writes the wanted state into a table in
memory and marks it as changed.

1. **Before a draw call**, `0xcf87c0` goes through the marks (words from `0x247c6d0`). It
   compares the wanted value (table from `0x247c700`) with the value set last (from
   `0x247cb60`).
2. If both are the same, it does nothing.
3. If they differ, it calls the small function for that kind of state, for example `0xcf7c00`
   for the vertex shader and `0xcf7cc0` for the depth and stencil state. This function makes
   the Direct3D call and notes the value as set.

Four small functions do this and then draw: `0xcf0bc0` (`DrawIndexed`), `0xcf0cc0` (`Draw`),
`0xcf0c40` (`DrawIndexedInstanced`) and `0xcf0d40` (`DrawInstanced`). Each adds one to a
counter at `0x248b214`. The first three also add a third of the number of points to
`0x248b1fc`; interpretation: a count of the triangles.

`0xcf9d50` asks Direct3D for the blend, depth, raster and shape settings and keeps them, and
`0xcf9e00` sets them again. The same two functions call both, `0xac4230` and `0xac4400`; these
two were not read in full.

Not in the tables: calls where the device or the context was first copied to another object or
handed over as an argument, and calls on textures, buffers and other objects of Direct3D.

### The device, `0x2488840`

| Method | Calls | Called from |
|---|---|---|
| `CreateBuffer` | 13 | `0xbfbf00`, `0xc11af0`, `0xc305f0`, `0xc51e40`, `0xcb5740`, `0xd3f0d0`, `0xd69530`, `0xda7ae0` |
| `CreateShaderResourceView` | 11 | `0xc11af0`, `0xc56c10`, `0xcb5740`, `0xd014c0`, `0xd05240`, `0xd556f0`, `0xda7ae0` |
| `CreateTexture2D` | 9 | `0xc051d0`, `0xc11af0`, `0xc482c0`, `0xc56c10`, `0xc58dc0`, `0xd556f0`, `0xdf0bd0` |
| `CreatePixelShader` | 3 | `0xbfbf00`, `0xd723b0` |
| `Release` | 3 | `0xc11990`, `0xc27f50` |
| `CreateBlendState` | 2 | `0xbfbf00`, `0xcf70d0` |
| `CreateDepthStencilState` | 2 | `0xbfbf00`, `0xcf7040` |
| `CreateInputLayout` | 2 | `0xbfbf00`, `0xd722f0` |
| `CreateQuery` | 2 | `0xc11af0`, `0xcb5740` |
| `CreateRasterizerState` | 2 | `0xbfbf00`, `0xcf6f90` |
| `CreateSamplerState` | 2 | `0xbfbf00`, `0xcf7160` |
| `CreateVertexShader` | 2 | `0xbfbf00`, `0xd723b0` |
| `CreateComputeShader` | 1 | `0xd723b0` |
| `CreateDomainShader` | 1 | `0xd723b0` |
| `CreateGeometryShader` | 1 | `0xd723b0` |
| `CreateGeometryShaderWithStreamOutput` | 1 | `0xd723b0` |
| `CreateHullShader` | 1 | `0xd723b0` |
| `GetDeviceRemovedReason` | 1 | `0xc28ad0` |
| `GetFeatureLevel` | 1 | `0xbfbf00` |
| `QueryInterface` | 1 | `0xc125e0` |

### The immediate context, `0x2488844`

| Method | Calls | Called from |
|---|---|---|
| `Map` | 41 | `0xadacd0`, `0xbf9ea0`, `0xc051d0`, `0xc28d50`, `0xc34350`, `0xc4b300`, `0xc52040`, `0xc52590`, `0xc58dc0`, `0xc62210`, `0xcb61a0`, `0xcb98f0`, `0xce41e0`, `0xce84c0`, `0xd19840`, `0xd19a80`, `0xd518c0`, `0xd55aa0`, `0xd81ae0`, `0xd84c80`, `0xd990f0`, `0xde0bf0`, `0xde2130`, `0xded310`, `0xdeda00`, `0xdee8e0` |
| `Unmap` | 28 | `0xc051d0`, `0xc52040`, `0xc52590`, `0xc58dc0`, `0xcb61a0`, `0xcb9a20`, `0xce4180`, `0xd19840`, `0xd19a80`, `0xd304c0`, `0xd518c0`, `0xd55aa0`, `0xd81ae0`, `0xd84c80`, `0xd99280`, `0xd99410`, `0xd9e6c0`, `0xde0bf0`, `0xde2130`, `0xdeda00`, `0xdee8e0` |
| `PSSetConstantBuffers` | 26 | `0xc12120`, `0xc13860`, `0xc46240`, `0xc52040`, `0xcb5fc0`, `0xce2410`, `0xce4de0`, `0xce72f0`, `0xce7f70`, `0xce83d0`, `0xcf0240`, `0xcf40e0`, `0xd0c000`, `0xd3f9b0`, `0xd518c0`, `0xd69600`, `0xd84740`, `0xd84c80`, `0xd94b90`, `0xde2130`, `0xde5900` |
| `VSSetConstantBuffers` | 24 | `0xc12120`, `0xc52590`, `0xcb61a0`, `0xcdddb0`, `0xce2410`, `0xce4de0`, `0xce72f0`, `0xcf0290`, `0xcf40b0`, `0xd0c000`, `0xd3f9b0`, `0xd4fad0`, `0xd50b30`, `0xd518c0`, `0xd53db0`, `0xd55aa0`, `0xd69600`, `0xd84c80`, `0xde2130`, `0xde3f80`, `0xde5900` |
| `Draw` | 18 | `0xc51700`, `0xc52040`, `0xc54270`, `0xce7730`, `0xcf0cc0`, `0xcfad60`, `0xd2c1a0`, `0xd42060`, `0xd469a0`, `0xd474f0`, `0xd6c750`, `0xd6cb90`, `0xd84c80`, `0xddff50`, `0xde0580`, `0xde2130`, `0xde3230` |
| `DrawIndexed` | 15 | `0xc432e0`, `0xc44760`, `0xcb61a0`, `0xce31e0`, `0xce3350`, `0xcf0bc0`, `0xd12f00`, `0xd19500`, `0xd19680`, `0xd19760`, `0xd44730`, `0xd44810`, `0xd518c0`, `0xd55aa0`, `0xdc30d0` |
| `CopyResource` | 10 | `0xc051d0`, `0xc58dc0`, `0xcb61a0`, `0xcb9a20`, `0xd04ef0`, `0xd19840`, `0xd19a80`, `0xd304c0`, `0xd57690`, `0xdee4c0` |
| `GetData` | 7 | `0xc2d360`, `0xcb61a0`, `0xd0cdc0`, `0xd9b2c0`, `0xdd24d0` |
| `PSSetShaderResources` | 7 | `0xc17170`, `0xcb5fc0`, `0xcf7eb0`, `0xd42060`, `0xde7840`, `0xde79b0` |
| `Begin` | 6 | `0xc2d260`, `0xcb61a0`, `0xd0c980`, `0xd3f9b0`, `0xd9b280`, `0xdcd720` |
| `End` | 6 | `0xc2d260`, `0xcb61a0`, `0xd0c980`, `0xd3f9b0`, `0xd9b2a0`, `0xdcd720` |
| `GSSetConstantBuffers` | 5 | `0xc12120`, `0xcb61a0`, `0xcf02e0`, `0xd69600`, `0xde2130` |
| `DSSetSamplers` | 3 | `0xcf84a0`, `0xd50b30`, `0xde7b20` |
| `DSSetShaderResources` | 3 | `0xcf8430`, `0xd50b30`, `0xde7b20` |
| `DrawIndexedInstanced` | 3 | `0xcf0c40`, `0xd518c0`, `0xd68a70` |
| `HSSetShaderResources` | 3 | `0xcf85c0`, `0xd50b30`, `0xde7b20` |
| `IASetPrimitiveTopology` | 3 | `0xcf7db0`, `0xcf9e00`, `0xd57690` |
| `Release` | 3 | `0xc11990`, `0xc27f50` |
| `UpdateSubresource` | 3 | `0xd05b30`, `0xd69600` |
| `ClearRenderTargetView` | 2 | `0xd86770`, `0xdb81e0` |
| `CopySubresourceRegion` | 2 | `0xd05a80`, `0xdee4c0` |
| `DSSetConstantBuffers` | 2 | `0xd69600`, `0xd777b0` |
| `GSSetShaderResources` | 2 | `0xcb61a0`, `0xcf8130` |
| `HSSetConstantBuffers` | 2 | `0xd69600`, `0xd777b0` |
| `IAGetPrimitiveTopology` | 2 | `0xcf9d50`, `0xd57690` |
| `OMSetBlendState` | 2 | `0xcf7d00`, `0xcf9e00` |
| `OMSetDepthStencilState` | 2 | `0xcf7cc0`, `0xcf9e00` |
| `OMSetRenderTargetsAndUnorderedAccessViews` | 2 | `0xcf7e40`, `0xcf8520` |
| `RSSetState` | 2 | `0xcf7c90`, `0xcf9e00` |
| `RSSetViewports` | 2 | `0xc138d0`, `0xd57880` |
| `SOSetTargets` | 2 | `0xcb61a0` |
| `VSSetShaderResources` | 2 | `0xc17170`, `0xcf8020` |
| `CSSetSamplers` | 1 | `0xcf8300` |
| `CSSetShader` | 1 | `0xcf8240` |
| `CSSetShaderResources` | 1 | `0xcf8270` |
| `CSSetUnorderedAccessViews` | 1 | `0xcf8390` |
| `DSSetShader` | 1 | `0xcf8400` |
| `DrawInstanced` | 1 | `0xcf0d40` |
| `GSGetConstantBuffers` | 1 | `0xcf77e0` |
| `GSSetSamplers` | 1 | `0xcf81c0` |
| `GSSetShader` | 1 | `0xcf7c30` |
| `HSSetSamplers` | 1 | `0xcf8610` |
| `HSSetShader` | 1 | `0xcf8590` |
| `IASetIndexBuffer` | 1 | `0xcf7d70` |
| `IASetVertexBuffers` | 1 | `0xcf7dd0` |
| `OMGetBlendState` | 1 | `0xcf9d50` |
| `OMGetDepthStencilState` | 1 | `0xcf9d50` |
| `OMSetRenderTargets` | 1 | `0xd57690` |
| `PSGetConstantBuffers` | 1 | `0xcf77e0` |
| `PSSetSamplers` | 1 | `0xcf7f70` |
| `PSSetShader` | 1 | `0xcf7c60` |
| `RSGetState` | 1 | `0xcf9d50` |
| `RSGetViewports` | 1 | `0xcf77e0` |
| `VSGetConstantBuffers` | 1 | `0xcf77e0` |
| `VSSetSamplers` | 1 | `0xcf80b0` |
| `VSSetShader` | 1 | `0xcf7c00` |

## Objects held in members (counted)

A script also asked which class a constructor puts into a member of an object.

- **A member of another object**, the large group: it settles practically nothing, 1 of 10,840
  calls (this count follows a few more calls than the table above). The class of the object
  that holds the member is itself not known.
- **A member of the function's own object:** 114 of 1,079 calls have one possible target.
- **Other global places:** 372 of 1,613 calls have one possible target.

Of these 487 calls, 388 go to the first function of the table. At the places that were
read, this is the call that deletes an object. These results are leads, not proof: the script
does not see a write by a helper function or by a function that does not know the object.
