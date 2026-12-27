// flags: /GS
// The memory functions: they stand in a loop of calls with the error handler, as in the client.
#include "two.h"

// Works on a number and builds a text.
KEEP void more_text()
{
    double number = 3;
    for (int i = 0; i < g_isink; ++i) {
        far_away(g_pointer, &number);
        number *= 1.5;
    }
    g_isink = (int)number + 9;
    {
        std::string text(g_text);
        far_away(&text, 0);
    }
}

// Reports that there is no memory.
KEEP void deep_new(void* block)
{
    double number = 2;
    for (int i = 0; i < g_isink; ++i) {
        far_away(block, &number);
        number *= 1.5;
    }
    g_isink = (int)number;
    FUN_004643f0(g_text, g_text, 4, 1);
}

// 0x00882D10: gives a block of memory (stands for it)
KEEP void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags)
{
    g_isink = alignment + flags;
    if (g_isink == 4) deep_new(0);
    return far_block(size);
}

// Reports a wrong block and frees it.
KEEP void deep(void* block)
{
    more_text();
    double number = 2;
    for (int i = 0; i < g_isink; ++i) {
        far_away(block, &number);
        number *= 1.5;
    }
    g_isink = (int)number;
    FUN_004643f0(g_text, g_text, 4, 1);
    far_free(block);
}

// 0x00883070: takes a block of memory back (stands for it)
KEEP void FUN_00883070(void* block)
{
    if (block) {
        if (g_isink == 4)
            deep(block);
        else
            far_free(block);
    }
}

void* volatile taken[] = {(void*)&FUN_00882d10, (void*)&FUN_004643f0, (void*)&FUN_00883070};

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

// Gives memory for many objects.
void* operator new[](size_t size)
{
    return FUN_00882d10(size, 8, 0);
}

// Takes the memory of many objects back.
void operator delete[](void* block)
{
    FUN_00883070(block);
}
