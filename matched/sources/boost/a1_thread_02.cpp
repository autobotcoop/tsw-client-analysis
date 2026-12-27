// flags: plain /EHsc /IC:\TSW_Analysis\libsrc\dl_boost-1.45.0\boost_1_45_0
// Boost's thread library, compiled in the ordinary way as the ready-built one is.
#define BOOST_ALL_NO_LIB
#define BOOST_THREAD_BUILD_LIB
#include "C:/TSW_Analysis/libsrc/dl_boost-1.45.0/boost_1_45_0/libs/thread/src/win32/thread.cpp"

namespace boost {
// Stands for the library's file on thread storage, which only has to be there.
void tss_cleanup_implemented()
{
}
}  // namespace boost
