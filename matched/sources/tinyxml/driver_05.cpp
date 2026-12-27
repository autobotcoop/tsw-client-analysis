// flags: /GS
// Calls the functions of the library from many places, as the game does; a function with a single
// caller would be merged into that caller.
#include "two.h"
#define TIXML_USE_STL
#include "tinyxml.h"

extern const char* volatile g_text;
extern volatile double g_number;
volatile double g_number;

// Reads a file.
template<int number>
KEEP void read_document()
{
    TiXmlDocument document;
    document.Parse(g_text, 0, TIXML_ENCODING_UTF8);
    const TiXmlElement* element = document.FirstChildElement(g_text);
    for (; element; element = element->NextSiblingElement(g_text)) {
        int value = number;
        double wide = number;
        g_pointer = (void*)element->Attribute(g_text);
        g_pointer = (void*)element->Attribute(g_text, &value);
        g_isink = element->QueryIntAttribute(g_text, &value);
        g_isink = element->QueryDoubleAttribute(g_text, &wide);
        g_pointer = (void*)element->GetText();
        g_pointer = (void*)element->FirstChildElement();
        g_pointer = (void*)element->FirstChildElement(g_text);
        g_pointer = (void*)element->NextSiblingElement();
        g_number = wide + value;
        for (const TiXmlAttribute* one = element->FirstAttribute(); one; one = one->Next())
            g_pointer = (void*)one->Value();
    }
    g_text = document.ErrorDesc();
}

// Builds a document and writes it.
template<int number>
KEEP void write_document()
{
    TiXmlDocument document;
    document.LinkEndChild(new TiXmlDeclaration("1.0", "UTF-8", "yes"));
    TiXmlElement* const element = new TiXmlElement(g_text);
    element->SetAttribute(g_text, g_text);
    element->SetAttribute(g_text, (int)g_isink);
    element->SetDoubleAttribute(g_text, g_number);
    element->LinkEndChild(new TiXmlText(g_text));
    element->LinkEndChild(new TiXmlComment(g_text));
    document.LinkEndChild(element);
    TiXmlElement copy(*element);
    g_pointer = document.InsertEndChild(copy);
    g_isink = document.SaveFile(g_text) + number;
    TiXmlPrinter printer;
    document.Accept(&printer);
    g_pointer = (void*)printer.CStr();
}

// Keeps the functions above in the program.
void (*volatile k_readers[])() = {&read_document<0>,
                                  &read_document<1>,
                                  &read_document<2>,
                                  &read_document<3>,
                                  &read_document<4>,
                                  &read_document<5>,
                                  &read_document<6>,
                                  &read_document<7>,
                                  &read_document<8>,
                                  &read_document<9>,
                                  &read_document<10>,
                                  &read_document<11>,
                                  &read_document<12>,
                                  &read_document<13>,
                                  &read_document<14>,
                                  &read_document<15>,
                                  &read_document<16>,
                                  &read_document<17>,
                                  &read_document<18>,
                                  &read_document<19>,
                                  &read_document<20>,
                                  &read_document<21>,
                                  &read_document<22>,
                                  &read_document<23>,
                                  &read_document<24>,
                                  &read_document<25>,
                                  &read_document<26>,
                                  &read_document<27>,
                                  &read_document<28>,
                                  &read_document<29>,
                                  &read_document<30>,
                                  &read_document<31>,
                                  &read_document<32>,
                                  &read_document<33>,
                                  &read_document<34>,
                                  &read_document<35>,
                                  &read_document<36>,
                                  &read_document<37>,
                                  &read_document<38>,
                                  &read_document<39>,
                                  0};

// Keeps the functions above in the program.
void (*volatile k_writers[])() = {&write_document<0>,
                                  &write_document<1>,
                                  &write_document<2>,
                                  &write_document<3>,
                                  &write_document<4>,
                                  &write_document<5>,
                                  &write_document<6>,
                                  &write_document<7>,
                                  &write_document<8>,
                                  &write_document<9>,
                                  &write_document<10>,
                                  &write_document<11>,
                                  &write_document<12>,
                                  &write_document<13>,
                                  &write_document<14>,
                                  &write_document<15>,
                                  &write_document<16>,
                                  &write_document<17>,
                                  &write_document<18>,
                                  &write_document<19>,
                                  &write_document<20>,
                                  &write_document<21>,
                                  &write_document<22>,
                                  &write_document<23>,
                                  &write_document<24>,
                                  &write_document<25>,
                                  &write_document<26>,
                                  &write_document<27>,
                                  &write_document<28>,
                                  &write_document<29>,
                                  &write_document<30>,
                                  &write_document<31>,
                                  &write_document<32>,
                                  &write_document<33>,
                                  &write_document<34>,
                                  &write_document<35>,
                                  &write_document<36>,
                                  &write_document<37>,
                                  &write_document<38>,
                                  &write_document<39>,
                                  0};

void destroy(std::string* text);

// The program's error function calls this one.
void vector_users(int number)
{
    destroy((std::string*)g_pointer);
    k_readers[number]();
    k_writers[number]();
}
