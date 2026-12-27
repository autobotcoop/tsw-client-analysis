// flags: /GS
// Reads and writes a text through a stream, from the game's own code.
#include "two.h"

#include <sstream>

// Reads a number out of a text.
int start_text(int number)
{
    std::stringstream* const both = new std::stringstream(g_text);
    *both << number;
    *both >> number;
    delete both;
    return number;
}

int g_text_started = start_text(g_isink);
