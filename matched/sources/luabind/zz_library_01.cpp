// flags: plain /EHsc
// Stands for the ready-built libraries in the client. They were compiled without link-time code
// generation and call the same string and stream functions, so those must keep ordinary calls.
#include <sstream>
#include <stdexcept>
#include <string>

extern const char* volatile g_text;
extern void* volatile g_pointer;

// Uses a string in every way that the libraries do.
__declspec(noinline) void library_strings()
{
    std::string first(g_text);
    std::string second(first);
    std::string third;
    third = second;
    third += first;
    third += g_text;
    third += *g_text;
    third.append(first, 1, 2);
    third.append(3, *g_text);
    third.assign(second, 1, 2);
    third.erase(1, 2);
    third.resize(third.size() + 4);
    third.reserve(third.size() + 90);
    g_pointer = (void*)third.c_str();
    if (first == second) throw std::runtime_error(first + second);
}

// Writes into a stream and reads the text back.
__declspec(noinline) void library_streams()
{
    std::stringstream report;
    report << g_text << std::endl << std::string(g_text) << 4 << *g_text << std::endl;
    const std::string text = report.str();
    g_pointer = (void*)text.c_str();
    std::stringstream both(text);
    int number = 0;
    both >> number;
    both.str(text);
    both.clear();
    both << number << ' ' << 2.5;
    g_pointer = (void*)(size_t)number;
}

std::string& (std::string::* volatile k_assign_text)(const char*) = &std::string::assign;
std::string& (std::string::* volatile k_set_text)(const char*) = &std::string::operator=;
void (*volatile k_library_strings)() = library_strings;
void (*volatile k_library_streams)() = library_streams;
int g_library_started = (k_library_strings(), k_library_streams(), 1);