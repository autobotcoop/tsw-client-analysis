// flags: /GS plain
extern volatile int g_isink; extern void* volatile g_pointer; void FUN_00883070(void* p); void far_away(void* a, double* d);
#define KEEP __declspec(noinline)
#define IMPORT extern "C" __declspec(dllimport) void __stdcall
IMPORT InitializeCriticalSection(void*); IMPORT EnterCriticalSection(void*); IMPORT LeaveCriticalSection(void*); IMPORT DeleteCriticalSection(void*);
struct Section { int data[6]; Section() { InitializeCriticalSection(data); } ~Section() { DeleteCriticalSection(data); } };
struct Link { Link* next; };
struct Pool { int gone; void* memory; Link* free; int fc; Pool *previous, *next; Pool(int n); ~Pool(); };
Section* FUN_00888830();
bool g_made; Section* g_section; Link* g_links; Pool* g_pools;
inline Section* section() { if (g_made) return g_section; g_made = true; return g_section = new Section; }
struct Hold { Section* s; Hold(Section* t) : s(t) { if (s) EnterCriticalSection(s); } ~Hold() { if (s) LeaveCriticalSection(s); } };
KEEP Pool::~Pool()
{
    Hold hold(section());
    if (free) { Link* n = free; while (n->next) n = n->next; Link* old = g_links; g_links = free; n->next = old; }
    if (g_pools == this) g_pools = next;
    if (previous) previous->next = next;
    if (next) next->previous = previous;
    if (!gone) { Section* s = FUN_00888830(); gone = 1; delete s; }
    FUN_00883070(memory);
}
