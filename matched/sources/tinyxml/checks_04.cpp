// flags: /GS
// The functions that the added checks call.
#include "two.h"
#include "checks.h"

#include <stdarg.h>
#include <stdio.h>
#include <windows.h>

// 0x00468FA0
KEEP std::string FUN_00468fa0(const char* format, ...)
{
    char text[1024];
    va_list arguments;
    va_start(arguments, format);
    _vsnprintf_s(text, sizeof(text), _TRUNCATE, format, arguments);
    return text;
}

// 0x0084A390: turns UTF-8 into UTF-16
KEEP void __fastcall FUN_0084a390(const char* text, int size, wchar_t* wide)
{
    if (!wide || !size || !text) return;
    wchar_t* const last = wide + size - 3;
    unsigned letter;
    do {
        letter = *text++;
        if ((letter & 0xf0) == 0xf0) {
            const unsigned second = text[0];
            const unsigned third = text[1];
            const unsigned fourth = text[2];
            text += 3;
            wide[0] = (wchar_t)((((((second >> 4 & 3) | (letter & 3) << 2) - 1 | 0xff60) << 4 |
                                  (second & 0xf0))
                                 << 2) |
                                (third >> 4 & 3));
            wide[1] = (wchar_t)((third & 0xc) << 6 | (fourth & 0x2c) | 0xd3);
            wide += 2;
        } else if ((letter & 0xe0) == 0xe0) {
            const unsigned second = text[0];
            const unsigned third = text[1];
            text += 2;
            *wide++ = (wchar_t)((letter << 6 | (second & 0x3f)) << 6 | (third & 0x3f));
        } else if ((letter & 0xc0) == 0xc0) {
            const unsigned second = *text++;
            *wide++ = (wchar_t)((letter & 0x1f) << 6 | (second & 0x3f));
        } else
            *wide++ = (wchar_t)letter;
    } while (letter && wide < last);
    *wide = 0;
}
// The client's str() has the plain calling form, so something in the program takes its address.
std::string (std::stringbuf::* volatile k_text)() const = &std::stringbuf::str;

// The same for taking over a text of a given length, and for a part of another string.
std::string& (std::string::* volatile k_assign)(const char*, size_t) = &std::string::assign;
std::string& (std::string::* volatile k_append)(const std::string&, size_t,
                                                size_t) = &std::string::append;
std::string& (std::string::* volatile k_append_text)(const char*, size_t) = &std::string::append;
// Reports with another text, as the rest of the game does.
KEEP void report_other(const char* text)
{
    std::ostringstream report;
    report << "other" << std::endl << text << std::endl;
    FUN_004643f0(report.str().c_str(), text, g_isink, 0);
}
void (*volatile k_report)(const char*) = &report_other;
// Calls the function with values that are not known beforehand.
KEEP void widen_any(const char* text)
{
    FUN_0084a390(text, g_isink, (wchar_t*)g_pointer);
    FUN_0084a390((const char*)g_pointer, g_isink, (wchar_t*)text);
}
void (*volatile k_widen)(const char*) = &widen_any;