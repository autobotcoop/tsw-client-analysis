// flags: /GS /DNDEBUG
#include <boost/format.hpp>
#include "log.h"
// 0x550900
KEEP void FUN_00550900(const char* channel, int level, const char* text)
{
    FUN_00465fd0(level, channel, "%s", boost::format(text).str().c_str());
}
// The client is built without exceptions; its boost::throw_exception leaves no code.
namespace boost { void throw_exception(const std::exception&) {} }
template<int N> KEEP void formats() { g_isink = boost::format(g_text).str().size() + N; }
void (* volatile k9[])() = { formats<1>, formats<2> };
