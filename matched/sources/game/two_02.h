#pragma once
#include <stddef.h>
#define KEEP __declspec(noinline)
extern volatile int g_isink; extern void* volatile g_pointer;
void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags); void FUN_00883070(void* p);
inline void* operator new(size_t n) { return FUN_00882d10(n, 8, 0); }
inline void operator delete(void* p) { FUN_00883070(p); }
#include <string>
struct Heap {
    virtual void s0(); virtual void s1(); virtual void s2(); virtual void s3(); virtual void s4();
    virtual void s5(); virtual void s6(); virtual void s7(); virtual void s8(); virtual void s9();
    virtual void* get(unsigned n, void* x); virtual void sb(); virtual void put(void* p);
};
extern Heap* g_heap;
