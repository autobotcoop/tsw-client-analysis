// flags: /GS plain
extern volatile int g_isink; extern void* volatile g_pointer; void FUN_00883070(void* p); void far_away(void* a, double* d);
#define KEEP __declspec(noinline)
#define IMPORT extern "C" __declspec(dllimport) void __stdcall
IMPORT InitializeCriticalSection(void*); IMPORT EnterCriticalSection(void*); IMPORT LeaveCriticalSection(void*); IMPORT DeleteCriticalSection(void*);
struct Section { int data[6]; Section() { InitializeCriticalSection(data); } ~Section() { DeleteCriticalSection(data); } };
struct Link { Link* next; };
struct Pool { int gone; void* memory; Link* free; int fc; Pool *previous, *next; Pool(int n); ~Pool(); };
Section* FUN_00888830();
static Section g_other; Section* FUN_00888830() { far_away(&g_other, 0); return &g_other; }
Pool::Pool(int n) : gone(n), memory(0), free(0), previous(0), next(0) { far_away(this, 0); }
Pool g_pool_1(1), g_pool_2(2); void use_pools() { far_away(&g_pool_1, 0); far_away(&g_pool_2, 0); }
struct State; void FUN_01582ed0(State* s, int table, int ref) { g_pointer = s; g_isink = table + ref; far_away(s, 0); }
void (* volatile k_use_pools)() = use_pools;
