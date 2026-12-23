// Writes one line per function: entry, body size, calling convention, whether it never returns, name.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;

public class ReveParity extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0])) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (f.getEntryPoint().getAddressSpace().isMemorySpace() && !isExternalBlock(f)) {
                    out.println(String.join("\t", Long.toHexString(f.getEntryPoint().getOffset()),
                        Long.toString(f.getBody().getNumAddresses()),
                        f.getCallingConventionName(),
                        Boolean.toString(f.hasNoReturn()), f.getName()));
                }
            }
        }
    }

    private boolean isExternalBlock(Function f) {
        var block = currentProgram.getMemory().getBlock(f.getEntryPoint());
        return block == null || block.getName().equals("EXTERNAL");
    }
}
