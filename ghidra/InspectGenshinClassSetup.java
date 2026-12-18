// Inspect class setup and its metadata-lock caller in the matched Genshin executable.
// @category Genshin

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class InspectGenshinClassSetup extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] addresses = {
            0x1400018F0L, // class setup; sets the initialized bit at class+0xC9
            0x14047F6A0L, // called by class setup under the metadata lock
            0x140498530L, // method setup
            0x1404930C0L, // object_new, which calls class setup under the metadata lock
            0x1404826C0L, // vtable builder
            0x140028A10L  // interface setup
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
