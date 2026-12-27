// flags: /GS /Oy plain
// What the Flash library's memory counts when it frees.
extern volatile int g_isink; struct Pool2 { void FUN_01458bc0(void* p); }; extern Pool2 g_pool2; extern int g_frees, g_frees_2; int g_frees, g_frees_2; Pool2 g_pool2;
void __cdecl pool_free(void* p) { if (p) { g_frees += 1; g_frees_2 += 1; g_pool2.FUN_01458bc0(p); } }

void (__cdecl* volatile k_pool_free)(void*) = pool_free;
