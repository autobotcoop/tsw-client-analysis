// flags: /GS
#include "two.h"
void far_away(void* a, double* d); void FUN_004643f0(const char* t, const char* f, int l, int v); extern const char* volatile g_text;
struct Control { long uses; };
struct Blocks { void* FUN_00887260(int size, int kind); }; Blocks g_blocks;
KEEP void* Blocks::FUN_00887260(int size, int kind)
{ double d = size; for (int i = 0; i < g_isink; ++i) { far_away(this, &d); d *= 1.5; } if (g_isink == 4) g_isink = kind; return FUN_00882d10((int)d, 4, 0); }
KEEP void __stdcall FUN_00417310(Control* c)
{ double d = c->uses; for (int i = 0; i < g_isink; ++i) { far_away(c, &d); d *= 2.5; } if (d > 7) g_isink = 5; FUN_00883070(c); }
KEEP void __stdcall FUN_004c6d40(Control* c)
{ double d = c->uses; for (int i = 0; i < g_isink; ++i) { far_away(c, &d); d *= 3.5; } if (d > 9) g_isink = 6; c->uses = (int)d; }
void* (Blocks::* volatile k_blocks)(int, int) = &Blocks::FUN_00887260; void* volatile k_controls[] = { (void*)&FUN_00417310, (void*)&FUN_004c6d40 };
