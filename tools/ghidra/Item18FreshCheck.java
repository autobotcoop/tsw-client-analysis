// READ_ONLY post-script (opus-derived; OPEN_ITEMS item 18, HISTORY.md line 1342): run on a FRESH headless import of the
// exe into a scratch project, after Ghidra's default auto-analysis and with no other script, to tell whether the three
// functions 0xb91c80, 0xb91d50, 0xb91e20 come from Ghidra 12.2's initial analysis (present here) or from its analysis
// of ApplyASNames' changes on 2026-11-08 (absent here). Also reports their callers and the 18 first-export functions of
// HISTORY.md line 932. Changes nothing in the program; writes one JSON file (path = first script argument).
// analyzeHeadless <scratch dir> <name> -import <exe> -scriptPath tools\ghidra -postScript Item18FreshCheck.java OUT -deleteProject
// @category TSW
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.FileWriter;

public class Item18FreshCheck extends GhidraScript {
    private static final String[] TARGETS = {"0xb91c80", "0xb91d50", "0xb91e20"};
    private static final String[] CALLERS = {"0xb91cf0", "0xb91dc0", "0xb91e80"};
    private static final String[] MISSING18 = {"0x40b59b", "0x4161cb", "0x44ff4b", "0x469d5f", "0x472749", "0x514bbb",
        "0x55c2ff", "0x610626", "0x6dbc83", "0x6df293", "0x720a2c", "0x986f47", "0xf38f22", "0xf3e2fa", "0x1110b3f",
        "0x1110c6f", "0x1110d9f", "0x1123e9e"};

    private String describe(FunctionManager functions, String text) {
        Address address = toAddr(text);
        Function at = functions.getFunctionAt(address);
        Function containing = functions.getFunctionContaining(address);
        String holder = (at == null && containing != null) ? "\"0x" + containing.getEntryPoint().toString() + "\"" : "null";
        return "\"" + text + "\": {\"function_at\": " + (at != null) + ", \"contained_in\": " + holder + "}";
    }

    private String group(FunctionManager functions, String[] addresses) {
        StringBuilder builder = new StringBuilder("{");
        for (int index = 0; index < addresses.length; index++) {
            if (index > 0) builder.append(", ");
            builder.append(describe(functions, addresses[index]));
        }
        return builder.append("}").toString();
    }

    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        FunctionManager functions = currentProgram.getFunctionManager();
        String json = "{\"artifact_type\": \"item18_fresh_check\", \"ghidra_version\": \""
            + ghidra.framework.Application.getApplicationVersion() + "\", \"program_sha256\": \""
            + currentProgram.getExecutableSHA256() + "\", \"function_count\": " + functions.getFunctionCount()
            + ", \"targets\": " + group(functions, TARGETS) + ", \"callers\": " + group(functions, CALLERS)
            + ", \"missing18\": " + group(functions, MISSING18) + "}";
        try (FileWriter writer = new FileWriter(arguments[0])) {
            writer.write(json);
        }
        println("Item18FreshCheck: wrote " + arguments[0]);
    }
}
