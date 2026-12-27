// flags: x87 /GS /EHsc /D__TBB_LIB_NAME=tbb.lib /DDO_ITT_NOTIFY /DUSE_WINTHREAD /D_CRT_SECURE_NO_DEPRECATE /D__TBB_BUILD=1 /D__TBB_DYNAMIC_LOAD_ENABLED=0 /D__TBB_NO_IMPLICIT_LINKAGE=1 /D_WIN32_WINNT=0x0501 /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\build\vsproject /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\rml\include /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\include /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\tbb /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\rml\client /IC:\Tools\libsrc\dl_tbb30_20110704oss\src\tbb30_20110704oss\src\old
#include <stdlib.h>
void* FUN_00882d10(unsigned size, unsigned alignment, unsigned flags);
void FUN_00883070(void* p);
static void* game_malloc(size_t size) { volatile unsigned tag = 0; return FUN_00882d10(size, 8, 0); }
static void game_free(void* block) { FUN_00883070(block); }
#define malloc game_malloc
#define free game_free
#include "C:/Tools/libsrc/dl_tbb30_20110704oss/src/tbb30_20110704oss/src/tbb/cache_aligned_allocator.cpp"
