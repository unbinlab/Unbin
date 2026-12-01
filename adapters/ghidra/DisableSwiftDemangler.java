// Ghidra 12.2 pre-script: disable Ghidra's per-symbol swift-demangle fork loop
// ("Demangler Swift") while keeping "Swift Type Metadata Analyzer" enabled.
// Unbin performs batched single-pass swift-demangle on exported Mach-O symbols.
import ghidra.app.script.GhidraScript;

public class DisableSwiftDemangler extends GhidraScript {
    @Override
    protected void run() throws Exception {
        setAnalysisOption(currentProgram, "Demangler Swift", "false");
    }
}
