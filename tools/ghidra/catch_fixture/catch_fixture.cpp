// Rev 1.37, amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2): compiled catch-continuation fixture.
// Written by the assistant for this fixture alone; no game code, no game text.
//
// Purpose: real VC++ 2010 C++ exception-handling data (FuncInfo magic 19930520-22, try-block map, handler array,
// catch funclets that return the continuation address as `mov eax, offset $LN; ret`) so that both implementations
// produce CATCH_CONTINUATION records in external_entrypoints from compiler output, not from hand-assembled bytes.
// Truth basis for the expected records: the compiler's assembly listing (/FAsc: handler and continuation labels and
// their offsets) and the linker map (/MAP: function addresses), not either implementation.
//
// Cases (each function noinline, so it keeps its own FuncInfo):
//   catch_one     one try block, one catch                    -> one handler, one continuation
//   catch_two     one try block, two catches (E&, ...)        -> two handlers; continuation(s) as the compiler emits
//                                                                them (same address: two records ordered by
//                                                                handler_address under the S3.9 rule)
//   nested        try { try {..} catch (E&) {.. rethrow-free throw ..} } catch (...) {..}
//                                                             -> two try blocks, inner continuation inside the outer
//                                                                try range
//   no_catch      a function with a destructor-only unwind (no catch)  -> control: FuncInfo without a handler, no record
//   thrower       throws; no EH of its own                    -> control: no FuncInfo, no record

struct E { int code; };

struct Guard {                       // a local with a destructor: unwind map entry without a catch
    volatile int* p;
    explicit Guard(volatile int* q) : p(q) { ++*p; }
    ~Guard() { --*p; }
};

volatile int g_sink;

__declspec(noinline) void thrower(int x)
{
    if (x > 0) { E e; e.code = x; throw e; }
}

__declspec(noinline) int catch_one(int x)
{
    int r = 1;
    try { thrower(x); r = 2; }
    catch (const E& e) { r = e.code + 10; }
    return r + g_sink;
}

__declspec(noinline) int catch_two(int x)
{
    int r = 1;
    try { thrower(x); r = 2; }
    catch (const E& e) { r = e.code + 20; }
    catch (...) { r = 3; }
    return r + g_sink;
}

__declspec(noinline) int nested(int x)
{
    int r = 1;
    try {
        try { thrower(x); r = 2; }
        catch (const E& e) { r = e.code + 30; thrower(x - 1); }
        r += 4;
    }
    catch (...) { r = 5; }
    return r + g_sink;
}

__declspec(noinline) int no_catch(int x)
{
    Guard g(&g_sink);
    thrower(x - 100);
    return g_sink;
}

int main(int argc, char**)
{
    int r = catch_one(argc) + catch_two(argc) + nested(argc);
    try { r += no_catch(argc); } catch (...) { r = -1; }
    return r;
}
