// flags: /GS
// The error handler: it stands in a loop of calls with the memory functions, as in the client.
#include "memory.h"

Lock* g_error_lock;

// Gives the lock of the error handler and makes it at the first call.
inline Lock* error_lock()
{
    if (!g_error_lock) g_error_lock = new Lock;
    return g_error_lock;
}

// 0x004643F0: reports an error (stands for it: the calls are the client's, the rest is not)
KEEP void FUN_004643f0(const char* text, const char* file, int line, int kind)
{
    Holder holder(error_lock());
    FUN_00884530();
    vector_users(g_isink);
    double number = line;
    far_away((void*)text, &number);
    g_pointer = (void*)file;
    g_isink = (int)number + kind;
}
