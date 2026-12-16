#ifndef _STUB_STDDEF
#define _STUB_STDDEF
typedef unsigned int size_t;
typedef int ptrdiff_t;
typedef unsigned short wchar_t;
#define NULL ((void*)0)
#define offsetof(s,m) ((size_t)&(((s*)0)->m))
#endif
