// flags: /GS x87 plain
// Numbers and truth of a value of the Flash library.
double not_a_number(); extern volatile int g_isink; extern void* volatile g_pointer;
extern const double g_zero; extern const double g_minus_zero; const double g_zero = 0.0; const double g_minus_zero = -0.0;
double zero_number(); bool __stdcall is_zero(double d); bool __stdcall is_minus_zero(double d);
struct Check { bool ok; Check(bool b) : ok(b) {} Check(const Check& o) : ok(o.ok) {} };
struct Letters { char pad[0x14]; int size; };
struct Value {
    int flags, extra; union { double n; int i; unsigned u; bool b; Letters* s; void* p; unsigned __int64 bits; };
    int kind() const { return flags & 0x1f; }
    __forceinline bool null() const { switch (kind()) { case 12: case 13: case 14: case 15: return p == 0; } return false; }
    Check number(double& out) const; bool truth() const; Check FUN_013acdc0(double& out, int kind) const;
};
Check Value::number(double& out) const
{
    switch (kind()) {
    case 4: out = n; break;
    case 0: out = not_a_number(); break;
    case 1: out = b ? 1.0 : zero_number(); break;
    case 2: out = i; break;
    case 3: out = u; break;
    default: return FUN_013acdc0(out, kind());
    }
    return true;
}
__forceinline bool not_number(double d) { union { double v; unsigned __int64 u; } w; w.v = d; return (w.u & 0x7ff0000000000000ui64) == 0x7ff0000000000000ui64 && (w.u & 0xfffffffffffffui64) != 0; }
bool Value::truth() const
{
    bool result = false;
    switch (kind()) {
    case 0: case 11: return false;
    case 1: return b;
    case 2: case 3: result = i != 0; break;
    case 4: if (not_number(n) || is_zero(n) || is_minus_zero(n)) return false; result = true; break;
    case 10: if (s == 0) return false; result = s->size != 0; break;
    case 12: case 13: case 14: case 15: if (null()) return false; result = true; break;
    case 5: case 7: case 16: case 17: result = true; break;
    }
    return result;
}
