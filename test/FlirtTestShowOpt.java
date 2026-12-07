// Test helper: prints the FLIRT analyzer's "Signature locations" option of the current program.
//@category FLIRT
import ghidra.app.script.GhidraScript;

public class FlirtTestShowOpt extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String v = getCurrentAnalysisOptionsAndValues(currentProgram).get("FLIRT Signatures.Signature locations");
		println("FlirtTestShowOpt: Signature locations = " + v);
	}
}
