// flags: plain /GS
// Stand-ins for the game's memory functions.
#include <stdlib.h>

// 0x00882D10: allocates memory (stands for it)
__declspec(noinline) void* FUN_00882d10(size_t size, size_t alignment, int kind)
{
    return _aligned_malloc(size + kind, alignment);
}

// 0x00883070: frees memory (stands for it)
__declspec(noinline) void FUN_00883070(void* memory)
{
    _aligned_free(memory);
}