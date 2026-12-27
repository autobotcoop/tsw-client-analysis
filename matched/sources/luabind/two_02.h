// Names that every file of this test program shares.
#pragma once
#include <stddef.h>
#define KEEP __declspec(noinline)
#include <string>

// Values that the compiler cannot know beforehand.
extern volatile int g_isink;
extern void* volatile g_pointer;
extern const char* volatile g_text;

// The game's memory functions and its error handler.
void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags);
void FUN_00883070(void* block);
void FUN_004643f0(const char* text, const char* file, int line, int kind);
std::string FUN_009778c0(const char* format, ...);
void* operator new(size_t size);
void operator delete(void* block);

// Stand for functions outside this program: one changes a value, two hold the memory.
void far_away(void* object, double* number);
void far_free(void* block);
void* far_block(unsigned size);

// Uses the library from many places.
void vector_users(int number);
