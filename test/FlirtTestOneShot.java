// Test helper (-postScript): runs an analyzer as a one-shot the way Analysis > One Shot does
// (program memory + external space), then lists functions whose name contains '?'.
// args: analyzer:<name>
//@category FLIRT
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.classfinder.ClassSearcher;

public class FlirtTestOneShot extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String name = getScriptArgs()[0].substring(9);
		Analyzer an = null;
		for (Analyzer a : ClassSearcher.getInstances(Analyzer.class)) {
			if (a.getName().equals(name)) an = a;
		}
		if (an == null) throw new IllegalStateException("no analyzer " + name);
		int before = countQ();
		AddressSet set = new AddressSet(currentProgram.getMemory());
		set.add(AddressSpace.EXTERNAL_SPACE.getMinAddress(), AddressSpace.EXTERNAL_SPACE.getMaxAddress());
		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
		mgr.scheduleOneTimeAnalysis(an, set);
		mgr.startAnalysis(monitor);
		println("FlirtTestOneShot: '?' names before " + before + ", after " + countQ());
	}

	private int countQ() {
		int n = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.getName().contains("?")) {
				if (n++ < 5) {
					StringBuilder sb = new StringBuilder("  " + f.getEntryPoint() + " " + f.getName() + " [" + f.getSymbol().getSource() + "]");
					for (Symbol s : currentProgram.getSymbolTable().getSymbols(f.getEntryPoint())) sb.append(" | " + s.getName() + "/" + s.getSymbolType());
					println(sb.toString());
				}
			}
		}
		return n;
	}
}
