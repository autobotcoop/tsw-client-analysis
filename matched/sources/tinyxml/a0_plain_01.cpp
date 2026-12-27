// flags: /GS plain
// A file compiled without link-time optimization that comes first. The linker takes the shared
// functions of strings and streams from here, so they are never merged into their callers and
// keep the plain calling form.
#include "two.h"
#include <iostream>
#include <sstream>

extern const char* volatile g_text;

// Uses a string in the usual ways.
void ordinary_strings()
{
    std::string text;
    std::string copy(g_text);
    text = copy;
    text = g_text;
    text += copy;
    text += g_text;
    text += 'a';
    text.append(copy, 1, 2);
    text.assign(copy, 1, 2);
    text.reserve(100);
    text.erase(1, 2);
    g_isink = (int)text.find(copy) + (int)text.find('a') + text.compare(copy);
}

// Uses a stream in the usual ways.
void ordinary_streams()
{
    std::ostringstream out;
    out << g_text << std::string(g_text) << 'a' << 1 << std::endl;
    std::string text = out.str();
    std::stringstream both(text);
    both >> text;
    g_isink = (int)text.size();
}

void (*volatile k_ordinary_strings)() = ordinary_strings;
void (*volatile k_ordinary_streams)() = ordinary_streams;