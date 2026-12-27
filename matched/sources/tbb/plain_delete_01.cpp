// flags: /GS plain
void FUN_00883070(void* p);
void operator delete(void* p) { FUN_00883070(p); }
