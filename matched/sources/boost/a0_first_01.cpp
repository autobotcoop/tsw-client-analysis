// flags: /GS
// The first function that the linker meets destroys a string. Freeing memory can report an error,
// the report builds a string, and building one can free memory: a cycle of calls. The linker cuts
// it where it closes, so entering through a destructor leaves the constructor's call to _Tidy.
#include "two.h"

// Destroys a string that stands somewhere else.
KEEP void destroy(std::string* text)
{
    text->~basic_string();
}

void (*volatile k_destroy)(std::string*) = destroy;