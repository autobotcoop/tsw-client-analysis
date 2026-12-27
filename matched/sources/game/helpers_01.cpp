// flags: /GS /EHsc
// Small helpers of the game: a value put back at the end, a list held by a pointer, a class with counted members.
#include "two.h"
#include <vector>
#include <map>
struct PutBack { bool* p; bool old; PutBack(bool* q, bool v) : p(q), old(*q) { *q = v; } KEEP ~PutBack() { if (p) *p = old; } };
void far_away(void* a, double* d); bool g_flag;
KEEP void use_put_back(int n) { PutBack a(&g_flag, n != 0); far_away(&a, 0); PutBack b((bool*)g_pointer, n > 3); far_away(&b, 0); }
void (* volatile k_helpers[])(int) = { use_put_back };
