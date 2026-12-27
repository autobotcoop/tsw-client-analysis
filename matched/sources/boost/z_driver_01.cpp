// flags: /GS
// The program's error function calls this one.
#include "two.h"

void destroy(std::string* text);
extern void (*volatile k_sessions[])();

// Destroys a string and runs a session.
void vector_users(int number)
{
    destroy((std::string*)g_pointer);
    k_sessions[number]();
}
