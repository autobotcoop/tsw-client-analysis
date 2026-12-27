// flags: /GS /EHsc plain
// A list held by a pointer, and the counted block of a shared pointer.
#include <vector>
#include <intrin.h>
struct Slot { int kind; int f4; void* p; int fc; }; typedef std::vector<Slot> Slots;
struct Owner { Slots* v; ~Owner(); void FUN_015ba5d0(); };
Owner::~Owner() { if (v) FUN_015ba5d0(); delete v; }
struct Block { virtual ~Block(); virtual void dispose(); virtual void destroy(); volatile long uses, weak;
    __forceinline void release() { if (_InterlockedDecrement(&uses) == 0) { dispose(); weak_release(); } }
    __forceinline void weak_release() { if (_InterlockedDecrement(&weak) == 0) destroy(); } };
struct Count { void* p; Block* b; ~Count(); }; Count::~Count() { if (b) b->release(); }
extern void (* volatile k_owner)(int); void use_owner(int n) { Owner o; o.v = new Slots; k_owner(n); Count c; c.b = (Block*)o.v; k_owner(n); }
void (* volatile k_owner)(int) = use_owner;
