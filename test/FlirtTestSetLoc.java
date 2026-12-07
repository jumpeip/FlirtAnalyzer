// Test helper (-preScript): sets the FLIRT analyzer's "Signature locations" option. args: loc:<path>
//@category FLIRT
import ghidra.app.script.GhidraScript;

public class FlirtTestSetLoc extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String loc = getScriptArgs()[0].substring(4);
		setAnalysisOption(currentProgram, "FLIRT Signatures.Signature locations", loc);
		println("FlirtTestSetLoc: " + loc);
	}
}
