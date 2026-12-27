// flags: /GS x87 plain
// Whole numbers of a value of the Flash library.
#include "flash.h"
Check Value::whole_number(int& out) const
{
    switch (kind()) {
    case 0: case 5: case 15: out = 0; break;
    case 2: case 7: out = i; break;
    case 1: out = b ? 1 : 0; break;
    case 3: out = u; break;
    case 4: out = FUN_0139cf50(n); break;
    case 10:
        if (s) { double d; if (!FUN_013b0b90(d).ok) return false; out = FUN_0139cf50(d); } else out = 0;
        break;
    default: {
        if (null()) { out = 0; break; }
        Value v; if (!FUN_013d5770(v, 0).ok) return false; if (!v.whole_number(out).ok) return false;
        break; }
    }
    return true;
}
Check Value::whole_unsigned(unsigned& out) const
{
    switch (kind()) {
    case 0: case 5: case 15: out = 0; break;
    case 3: out = u; break;
    case 2: out = i; break;
    case 1: out = b ? 1 : 0; break;
    case 4: out = FUN_0139cf50(n); break;
    case 10:
        if (s) { double d; if (!FUN_013b0b90(d).ok) return false; out = FUN_0139cf50(d); } else out = 0;
        break;
    default: {
        if (null()) { out = 0; break; }
        Value v; if (!FUN_013d5770(v, 0).ok) return false; if (!v.whole_unsigned(out).ok) return false;
        break; }
    }
    return true;
}
void Value::release() { unsigned f = flags; if ((char)(f & 0x1f) > 9) { if ((f >> 9) & 1) FUN_0139f1c0(); else FUN_013a9a30(); } }

Check (Value::* volatile k_whole)(int&) const = &Value::whole_number; Check (Value::* volatile k_whole_2)(unsigned&) const = &Value::whole_unsigned; void (Value::* volatile k_release)() = &Value::release;
