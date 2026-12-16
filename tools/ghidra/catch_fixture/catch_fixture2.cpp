// Rev 1.37, amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2): second compiled catch-continuation fixture.
// Written by the assistant for this fixture alone; no game code, no game text. Built with /EHa (the game code's
// exception model), unlike catch_fixture.cpp (/EHsc). The exe is never run; it is read statically only.
//
// Purpose: the same-address case of the S3.9 order of external_entrypoints. Two (or three) catch handlers of one try
// block that return the SAME continuation address give records with equal address and entry_kind, so only the
// tiebreak by handler_address orders them. The first fixture did not exercise this: in catch_two the compiler emitted
// a separate continuation for each catch because the catch bodies left different values in r.
// Design for one shared continuation: the catch bodies change no local that is live after the try statement (they
// write only the volatile global, or nothing), so every catch funclet can return the label after the try statement.
// Whether the compiler actually emits one shared continuation is read from the listing (/FAsc) and the map, not
// assumed: the truth table states for each function which handlers share a continuation.
//
// Cases (each function noinline, so it keeps its own FuncInfo):
//   share_two     one try block, catch (const E&) + catch (...), bodies write only g_sink  -> 2 handlers, 1 continuation
//   share_three   one try block, catch (const E&) + catch (int) + catch (...), bodies write only g_sink
//                                                                          -> 3 handlers, 1 continuation
//   share_empty   one try block, catch (const E&) {} + catch (...) {}      -> 2 handlers, 1 continuation
//   catch_one_a   one try block, one catch (control for the /EHa funclet form)  -> 1 handler, 1 continuation
//   thrower       throws; no EH of its own                                 -> control: no FuncInfo, no record

struct E { int code; };

volatile int g_sink;

__declspec(noinline) void thrower(int x)
{
    if (x > 0) { E e; e.code = x; throw e; }
}

__declspec(noinline) int share_two(int x)
{
    try { thrower(x); g_sink = 1; }
    catch (const E& e) { g_sink = e.code + 20; }
    catch (...) { g_sink = 3; }
    return g_sink;
}

__declspec(noinline) int share_three(int x)
{
    try { thrower(x); g_sink = 1; }
    catch (const E& e) { g_sink = e.code + 40; }
    catch (int i) { g_sink = i + 50; }
    catch (...) { g_sink = 6; }
    return g_sink;
}

__declspec(noinline) int share_empty(int x)
{
    try { thrower(x); g_sink = 1; }
    catch (const E&) { }
    catch (...) { }
    return g_sink;
}

__declspec(noinline) int catch_one_a(int x)
{
    int r = 1;
    try { thrower(x); r = 2; }
    catch (const E& e) { r = e.code + 10; }
    return r + g_sink;
}

int main(int argc, char**)
{
    return share_two(argc) + share_three(argc) + share_empty(argc) + catch_one_a(argc);
}
