// Inspect field access and GC-handle API candidates in the matched executable.
// @category Genshin

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class InspectGenshinHandles extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] addresses = {
            0x142062400L, 0x14047B8B0L, 0x1404822C0L,
            0x1420624B0L, 0x1420624E0L, 0x1420501C0L, 0x14005E140L,
            0x141D0C4A0L, 0x1404A3380L,
            0x1404AD3F0L, 0x14002F3A0L, 0x1404B8410L, 0x1404AD570L,
            0x1404A1270L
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
