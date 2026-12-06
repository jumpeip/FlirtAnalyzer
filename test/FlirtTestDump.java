// Test helper (-postScript): writes addr<TAB>name<TAB>source for non-default function names
// and lists FLIRT/FID bookmarks counts. args: out:<file>
//@category FLIRT
import java.io.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;

public class FlirtTestDump extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String out = getScriptArgs()[0].substring(4);
		int n = 0, conflicts = 0;
		try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (f.getSymbol().getSource() == SourceType.DEFAULT || f.isThunk()) continue;
				w.println(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getSymbol().getSource());
				n++;
				if (f.getName().startsWith("FID_conflict:")) conflicts++;
			}
		}
		println("FlirtTestDump: " + n + " named, " + conflicts + " FID_conflict, of " +
			currentProgram.getFunctionManager().getFunctionCount() + " functions; property=" +
			currentProgram.getOptions("Program Information").getString("FLIRT Signatures Applied", "-"));
	}
}
