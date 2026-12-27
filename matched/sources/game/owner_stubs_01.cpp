// flags: /GS plain
extern volatile int g_isink; struct Owner { void* v; void FUN_015ba5d0(); }; void Owner::FUN_015ba5d0() { g_isink = 11; v = 0; }
