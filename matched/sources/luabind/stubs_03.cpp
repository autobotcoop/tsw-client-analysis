// flags: /GS plain
// Stands for what lies outside this program; the linker's optimizer cannot look into this file.
#include <cstdlib>
#include <string>

struct Heap;
Heap* g_heap;
volatile const void* g_sink;
volatile int g_isink;
void* volatile g_pointer;
const char* volatile g_text = "x";

// Gives a block of memory.
void* far_block(unsigned size)
{
    return malloc(size);
}

// Takes a block of memory back.
void far_free(void* block)
{
    free(block);
}

// Keeps an object and changes a number.
void far_away(void* object, double* number)
{
    g_sink = object;
    if (number) *number += 1.0;
}

// Builds strings as a ready-built library does.
void plain_strings()
{
    std::string text(g_text);
    g_pointer = new std::string(text);
    g_isink = text.size();
}

void (*volatile k_plain)() = plain_strings;

struct Counts;

// Stands for the game's function that destroys an object without users.
bool destroy_unused(Counts* object)
{
    g_pointer = object;
    return g_isink != 0;
}
