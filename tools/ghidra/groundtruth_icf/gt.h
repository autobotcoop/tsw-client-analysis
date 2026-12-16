// Shared declaration between gt_a.cpp (/GR) and gt_b.cpp (/GR-). No class crosses the two translation units, so no
// vtable is emitted once with and once without RTTI.
namespace gt { int useRttiless(int sel); }
