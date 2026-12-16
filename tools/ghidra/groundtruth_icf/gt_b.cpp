// Case G of the ground-truth program: classes compiled without RTTI (/GR-), so their vtables have no Complete Object
// Locator. R8::r is identical to A1::f in gt_a.cpp (folds); R9::r9 is unique; the trivial destructors' scalar deleting
// destructors fold with those of gt_a.cpp.
#include "gt.h"

namespace gt {
struct R8 { int k; R8() : k(17) {} virtual ~R8() {} virtual int r(); };
struct R9 : R8 { virtual int r(); virtual int r9(); };
int R8::r() { return 7; }
int R9::r() { return k * 109 + 25; }
int R9::r9() { return k * 113 + 26; }

int useRttiless(int sel) {
    R8* p[2] = { new R8, new R9 };
    int r = p[sel & 1]->r() + p[(sel + 1) & 1]->r() + static_cast<R9*>(p[1])->r9();
    delete p[0]; delete p[1];
    return r;
}
}  // namespace gt
