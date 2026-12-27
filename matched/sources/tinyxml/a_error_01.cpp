// flags: /GS
// The error handler: it stands in a loop of calls with the memory functions, as in the client.
#include "two.h"

// 0x004643F0: reports an error (stands for it: the calls are the client's, the rest is not)
KEEP void FUN_004643f0(const char* text, const char* file, int line, int kind)
{
    vector_users(g_isink);
    double number = line;
    far_away((void*)text, &number);
    g_pointer = (void*)file;
    g_isink = (int)number + kind;
}
