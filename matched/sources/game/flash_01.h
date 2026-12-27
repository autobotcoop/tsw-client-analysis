#pragma once
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Node { char pad[0xc]; int count; void FUN_011cfab0(); __forceinline void drop() { if (--count == 0) FUN_011cfab0(); } };
struct Str { Node* p; Str() {} Str(const Str& o) : p(o.p) { ++p->count; } ~Str() { p->drop(); }
    Str& operator=(const Str& o) { Node* q = o.p; ++q->count; p->drop(); p = q; return *this; } };
struct Thing3 { void* v; int f4; unsigned refs; void FUN_0113bab0(); __forceinline void drop() { if (refs & 0x3fffff) { --refs; FUN_0113bab0(); } } };
struct Sp { Thing3* p; ~Sp() { if (p && !((unsigned)p & 1)) p->drop(); } };
struct Value {
    int flags, extra; union { double n; int i; unsigned u; bool b; Node* s; void* p; };
    Value() : flags(0), extra(0) {}
    ~Value() { FUN_01139410(); }
    int kind() const { return flags & 0x1f; }
    __forceinline bool null() const { switch (kind()) { case 12: case 13: case 14: case 15: return p == 0; } return false; }
    Check FUN_013b0b90(double& out) const; Check FUN_013d5770(Value& out, int hint) const; void FUN_01139410(); void FUN_013aa030(Thing3* o);
    Check whole_number(int& out) const; Check whole_unsigned(unsigned& out) const; void FUN_0139f1c0(); void FUN_013a9a30(); void release();
};
int __cdecl FUN_0139cf50(double d);
