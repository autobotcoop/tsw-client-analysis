// flags: /GS
// Sets and removes a hook, so that the linker keeps the library.
#include <windows.h>
#include "C:/TSW_Analysis/libsrc/dl_mhook_old/v2.1_game/mhook-lib/mhook.h"

extern "C" __declspec(dllexport) int set_hook(void** system_function, void* own_function)
{
    return Mhook_SetHook(system_function, own_function);
}

extern "C" __declspec(dllexport) int remove_hook(void** hooked_function)
{
    return Mhook_Unhook(hooked_function);
}

// The variable that the test frame writes to.
volatile int g_isink;
