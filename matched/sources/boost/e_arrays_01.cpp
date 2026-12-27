// flags: /GS
// The memory functions for arrays, as in the game.
#include "two.h"

// Gives memory for an array of objects.
void* operator new[](size_t size)
{
    return FUN_00882d10(size, 8, 0);
}
