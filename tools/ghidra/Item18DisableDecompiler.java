// Headless PRE-script (opus-derived; OPEN_ITEMS item 18, HISTORY.md line 1345): runs after the import and before
// analysis on a FRESH scratch import only (never on the live project). Reads every analysis option with
// getCurrentAnalysisOptionsAndValues (Ghidra API) and writes them to the JSON file given as the first argument; then
// switches off the top-level analyzer switches (no "." in the option name) whose name contains "Decompiler" and whose
// value is true, with setAnalysisOption, and lists them in the same file. No analyzer name is assumed.
// @category TSW
import ghidra.app.script.GhidraScript;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public class Item18DisableDecompiler extends GhidraScript {
    private static String quote(String text) {
        return "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        Map<String, String> options = new TreeMap<>(getCurrentAnalysisOptionsAndValues(currentProgram));
        List<String> disabled = new ArrayList<>();
        for (Map.Entry<String, String> entry : options.entrySet()) {
            String name = entry.getKey();
            if (!name.contains(".") && name.contains("Decompiler") && "true".equalsIgnoreCase(entry.getValue())) {
                setAnalysisOption(currentProgram, name, "false");
                disabled.add(name);
            }
        }
        StringBuilder json = new StringBuilder("{\"artifact_type\": \"item18_analysis_options\", \"disabled\": [");
        for (int index = 0; index < disabled.size(); index++) {
            json.append(index > 0 ? ", " : "").append(quote(disabled.get(index)));
        }
        json.append("], \"options_before\": {");
        int count = 0;
        for (Map.Entry<String, String> entry : options.entrySet()) {
            json.append(count++ > 0 ? ", " : "").append(quote(entry.getKey())).append(": ")
                .append(quote(String.valueOf(entry.getValue())));
        }
        json.append("}}");
        try (FileWriter writer = new FileWriter(arguments[0])) {
            writer.write(json.toString());
        }
        println("Item18DisableDecompiler: disabled " + disabled);
    }
}
