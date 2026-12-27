// flags: /GS
// The game's operators new and delete, in a file of their own.
#include "memory.h"

// Gives memory for an object.
void* operator new(size_t size)
{
    return FUN_00882d10(size, 8, 0);
}

// Takes the memory of an object back.
void operator delete(void* block)
{
    FUN_00883070(block);
}
