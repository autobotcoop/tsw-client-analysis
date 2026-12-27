#pragma once
#include <string>
#define KEEP __declspec(noinline)
extern volatile int g_isink; extern void* volatile g_pointer;
void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags);
inline void* operator new(size_t n) { return FUN_00882d10(n, 8, 0); }
