// Test helper (-preScript): sets FLIRT analyzer options for a headless run.
// args: report:<file> [selection:BEST_MATCH|GREEDY|ALL] [fid:true|false] [flirt:true|false]
//       [bundled:true|false] [sigs:<file or dir>]
//@category FLIRT
import java.util.*;
import ghidra.app.script.GhidraScript;

public class FlirtTestOptions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Map<String, String> a = new HashMap<>();
		for (String s : getScriptArgs()) {
			int i = s.indexOf(':');
			if (i > 0) a.put(s.substring(0, i), s.substring(i + 1));
		}
		if (a.containsKey("report")) setAnalysisOption(currentProgram, "FLIRT Signatures.Report file", a.get("report"));
		if (a.containsKey("selection")) setAnalysisOption(currentProgram, "FLIRT Signatures.Signature selection", a.get("selection"));
		if (a.containsKey("fid")) setAnalysisOption(currentProgram, "Function ID", a.get("fid"));
		if (a.containsKey("bundled")) setAnalysisOption(currentProgram, "FLIRT Signatures.Use bundled signatures", a.get("bundled"));
		if (a.containsKey("sigs")) setAnalysisOption(currentProgram, "FLIRT Signatures.Signature locations", a.get("sigs"));
		if (a.containsKey("flirt")) setAnalysisOption(currentProgram, "FLIRT Signatures", a.get("flirt"));
		println("FlirtTestOptions: " + a);
	}
}
