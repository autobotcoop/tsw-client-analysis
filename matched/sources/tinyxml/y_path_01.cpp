// flags: plain
// A function of the game that is not written yet.
extern void* volatile g_pointer;

// 0x00847680: finds the full path of a file name (stands for it)
__declspec(noinline) bool FUN_00847680(char* path, int size, const char* name, int flags)
{
    g_pointer = path + size;
    g_pointer = (void*)(name + flags);
    return g_pointer != 0;
}
