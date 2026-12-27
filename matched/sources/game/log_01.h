// Local test file: 0x6a8cb0 with the log functions it calls.
#pragma once
#define KEEP __declspec(noinline)
struct C_6a8cb0 { void FUN_006a8cb0(); };
bool FUN_0046ee80(int* log, int level, const char* channel);
void FUN_00550900(const char* channel, int level, const char* text);
void FUN_00465fd0(int level, const char* channel, const char* format, ...);
extern const char* volatile g_text;
extern volatile int g_isink;
