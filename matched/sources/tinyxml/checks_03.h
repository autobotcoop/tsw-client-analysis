// The checks that the game added to the library, and the functions they call.
#pragma once

#include <errno.h>
#include <sstream>
#include <string>

// Shows an error.
void FUN_004643f0(const char* text, const char* file, int line, int flag);

// Writes a text with numbers in it.
std::string FUN_00468fa0(const char* format, ...);

// Turns a text into one with wide letters.
void __fastcall FUN_0084a390(const char* text, int size, wchar_t* wide);

// The client holds this path in the library's functions.
const char CHECKED_FILE[] = "qq\\qqqqqqq\\qqqqq\\qqqqqqqqqqqqqq"
                            "rr\\rrrr\\rrrrrrrrrr\\rrrrrrrrrrrrr\\rrrrrr\\rrrrrrrrrrrrrrrrrrr";

// Reports a failed write with the number of the error. The game has the same code at every write.
#define WRITE_CHECK(failed, line, ...)                                                             \
    if (failed) {                                                                                  \
        std::ostringstream report;                                                                 \
        report << "false" << std::endl << FUN_00468fa0(__VA_ARGS__) << std::endl;                  \
        FUN_004643f0(report.str().c_str(), CHECKED_FILE, line, 1);                                 \
    }
