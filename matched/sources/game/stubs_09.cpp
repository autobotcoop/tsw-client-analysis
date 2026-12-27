// flags: /GS plain
#include "log.h"
volatile const void* g_sink; volatile int g_isink; const char* volatile g_text;
bool DAT_01ac80e3; int DAT_02492098; int DAT_02490660;
bool FUN_0046ee80(int* log, int level, const char* channel) { g_sink = channel; return *log == level; }
void FUN_00465fd0(int l, const char* c, const char* f, ...) { g_isink = l; g_sink = c; g_sink = f; }
