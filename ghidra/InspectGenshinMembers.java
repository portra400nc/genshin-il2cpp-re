// Inspect only the member API candidates in the matched Genshin executable.
// @category Genshin

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;

public class InspectGenshinMembers extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] addresses = {
            0x140499830L, // class_is_subclass_of; 7.3 has no export stub
            0x1404AD040L, // 7.3 has no export stub
            0x140026EA0L, // class_from_name
            0x140496CB0L,
            0x1404AD1A0L, // 7.3 has no export stub
            0x140490670L, // nested-type iterator
            0x1404AD2B0L, // class_get_methods; class +0x90 method array, +0xC0 count
            0x14001CF00L,
            0x14001CF10L,
            0x141D1C900L,
            0x1404A90F0L,
            0x140036B80L, // candidate class_get_field_from_name
            0x140036B90L, // field-name lookup body
            0x14047B8B0L  // candidate field_static_get_value
        };
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try {
            for (long offset : addresses) {
                Address address = toAddr(offset);
                disassemble(address);
                Function function = getFunctionAt(address);
                if (function == null)
                    function = createFunction(address, null);
                println("=== " + address + " ===");
                if (function == null) {
                    println("No function at address");
                    continue;
                }
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                println(result.decompileCompleted()
                    ? result.getDecompiledFunction().getC()
                    : "Decompilation failed: " + result.getErrorMessage());
            }
        } finally {
            decompiler.dispose();
        }
    }
}
