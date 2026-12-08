package flirt;

import java.io.PrintWriter;
import java.util.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Chooses which FLIRT signatures fit a program and names the library functions they match.
 *
 * Naming rules: names a user or an importer set are never touched; Function ID conflicts
 * ("FID_conflict:...") are replaced by a unique FLIRT match; other analysis names (e.g. from
 * Function ID) are kept unless {@link Settings#replaceAnalysisNames} is set; unnamed
 * functions get the FLIRT name with source ANALYSIS.
 */
public class FlirtApplier {

	public static final String BOOKMARK_CATEGORY = "FLIRT";
	static final String FID_CONFLICT = "FID_conflict:";
	static final String FID_CONFLICT_BOOKMARK = "Function ID Conflict";

	public enum Selection {
		/** The single signature that matches the most functions. */
		BEST_MATCH("Best match"),
		/** The best match, then each other signature that matches enough still-unmatched functions. */
		GREEDY("Best match + gap fill"),
		/** Every compatible signature that matches at least the minimum, best first. */
		ALL("All signatures");

		private final String label;

		Selection(String label) {
			this.label = label;
		}

		@Override
		public String toString() {
			return label;
		}
	}

	public static class Settings {
		public Selection selection = Selection.GREEDY;
		public int minMatches = 10;
		public boolean replaceAnalysisNames = false;
		public boolean resolveFidConflicts = true;
		public boolean callTargets = false;
		public boolean bookmarks = true;
		public boolean comments = false;
	}

	public static class Stats {
		public int named, confirmed, fidResolved, keptUser, keptAnalysis, ambiguous, placeholders,
			candidates;
		public final List<String> applied = new ArrayList<>();

		@Override
		public String toString() {
			return String.format(
				"%d named, %d confirmed existing names, %d FID conflicts resolved, " +
					"%d kept (user/imported), %d kept (other analysis name differs), " +
					"%d ambiguous, %d placeholder names skipped, %d candidates; signatures: %s",
				named, confirmed, fidResolved, keptUser, keptAnalysis, ambiguous, placeholders,
				candidates,
				applied.isEmpty() ? "none" : String.join(", ", applied));
		}
	}

	private final Program program;
	private final Settings cfg;
	private final TaskMonitor monitor;
	private final PrintWriter report;
	public final Stats stats = new Stats();
	private final Map<Address, byte[]> bytes = new HashMap<>();
	private final Map<Address, Integer> avail = new HashMap<>();
	/** Entry points whose names changed (for the analysis manager). */
	public final AddressSet changed = new AddressSet();

	public FlirtApplier(Program program, Settings cfg, TaskMonitor monitor, PrintWriter report) {
		this.program = program;
		this.cfg = cfg;
		this.monitor = monitor;
		this.report = report;
	}

	// ---------------------------------------------------------------- candidates
	public Set<Address> candidates(AddressSetView set) {
		Set<Address> out = new TreeSet<>();
		for (Function f : program.getFunctionManager().getFunctions(set, true)) {
			if (!f.isExternal() && !f.isThunk()) out.add(f.getEntryPoint());
		}
		if (cfg.callTargets) {
			ReferenceManager rm = program.getReferenceManager();
			AddressSetView exec = program.getMemory().getExecuteSet().intersect(set);
			AddressIterator it = rm.getReferenceDestinationIterator(exec, true);
			while (it.hasNext()) {
				Address a = it.next();
				if (program.getFunctionManager().getFunctionContaining(a) != null) continue;
				for (Reference r : rm.getReferencesTo(a)) {
					if (r.getReferenceType().isCall()) {
						out.add(a);
						break;
					}
				}
			}
		}
		stats.candidates = out.size();
		return out;
	}

	private byte[] bytesAt(Address a) {
		byte[] b = bytes.get(a);
		if (b == null) {
			b = new byte[FlirtSignature.READ];
			int n;
			try {
				n = program.getMemory().getBytes(a, b);
			}
			catch (MemoryAccessException e) {
				n = 0;
			}
			bytes.put(a, b);
			avail.put(a, n);
		}
		return b;
	}

	private List<FlirtSignature.Module> match(FlirtSignature s, Address a) {
		byte[] b = bytesAt(a);
		int n = avail.get(a);
		return n < 1 ? List.of() : s.match(b, n);
	}

	// ---------------------------------------------------------------- selection
	/** Signatures to apply, in order, chosen by byte matches over the candidates. */
	public List<FlirtSignature> select(List<FlirtSignature> sigs, Set<Address> cands)
			throws CancelledException {
		Map<FlirtSignature, Set<Address>> hits = new LinkedHashMap<>();
		monitor.initialize(sigs.size());
		for (FlirtSignature s : sigs) {
			monitor.setMessage("FLIRT: scoring " + s.file.getName());
			Set<Address> h = new HashSet<>();
			for (Address a : cands) {
				monitor.checkCancelled();
				if (!match(s, a).isEmpty()) h.add(a);
			}
			hits.put(s, h);
			monitor.incrementProgress(1);
			log(null, String.format("score %s: %d / %d", s.file.getName(), h.size(), cands.size()));
		}
		List<FlirtSignature> order = new ArrayList<>();
		Set<Address> covered = new HashSet<>();
		int best = 0;
		while (!hits.isEmpty()) {
			FlirtSignature pick = null;
			int gain = -1;
			for (Map.Entry<FlirtSignature, Set<Address>> e : hits.entrySet()) {
				int g = 0;
				for (Address a : e.getValue()) {
					if (!covered.contains(a)) g++;
				}
				if (cfg.selection == Selection.ALL) g = e.getValue().size();
				if (g > gain) {
					gain = g;
					pick = e.getKey();
				}
			}
			if (order.isEmpty()) best = gain;
			// gap-fill signatures must name enough new functions, and at least 5% of the best
			int need = order.isEmpty() || cfg.selection == Selection.ALL ? cfg.minMatches
					: Math.max(cfg.minMatches, best / 20);
			if (gain < Math.max(1, need)) break;
			order.add(pick);
			covered.addAll(hits.remove(pick));
			if (cfg.selection == Selection.BEST_MATCH) break;
		}
		return order;
	}

	// ---------------------------------------------------------------- applying
	/** Applies the signatures in order; later ones only handle entries earlier ones did not. */
	public void apply(List<FlirtSignature> sigs, Set<Address> cands) throws CancelledException {
		Set<Address> claimed = new HashSet<>();   // decided by an earlier signature
		for (FlirtSignature s : sigs) {
			Set<Address> done = new HashSet<>(claimed);
			int before = stats.named + stats.confirmed + stats.fidResolved;
			monitor.setMessage("FLIRT: applying " + s.file.getName());
			for (int pass = 1; pass <= 4; pass++) {
				int progress = stats.named + stats.fidResolved;
				int pending = 0;
				monitor.initialize(cands.size());
				for (Address a : cands) {
					monitor.checkCancelled();
					monitor.incrementProgress(1);
					if (done.contains(a)) continue;
					int r = matchAt(a, s);
					if (r == 2) claimed.add(a);
					if (r != 0) done.add(a);
					else pending++;
				}
				// another pass only helps when names were added and some refs were unresolved
				if (pending == 0 || stats.named + stats.fidResolved == progress) break;
			}
			int got = stats.named + stats.confirmed + stats.fidResolved - before;
			stats.applied.add(s.file.getName() + " (" + got + ")");
		}
	}

	/** @return 2 decided (named, kept or ambiguous), 1 no match, 0 deferred (unnamed ref). */
	private int matchAt(Address a, FlirtSignature s) {
		List<FlirtSignature.Module> hits = match(s, a);
		if (hits.isEmpty()) return 1;
		List<FlirtSignature.Module> ok = new ArrayList<>();
		boolean deferred = false;
		for (FlirtSignature.Module m : hits) {
			int st = refState(a, m);
			if (st > 0) ok.add(m);
			else if (st == 0) deferred = true;
		}
		if (ok.isEmpty()) return deferred ? 0 : 1;
		int best = ok.stream().mapToInt(FlirtSignature.Module::specificity).max().getAsInt();
		Set<String> names = new TreeSet<>();
		FlirtSignature.Module pick = null;
		for (FlirtSignature.Module m : ok) {
			if (m.specificity() == best) {
				names.add(m.name());
				if (pick == null) pick = m;
			}
		}
		if (names.size() > 1) {
			stats.ambiguous++;
			String all = String.join(" | ", names);
			log(a, "AMBIGUOUS " + all);
			if (cfg.bookmarks) bookmark(a, "Ambiguous: " + all);
			return 2;
		}
		name(a, pick);
		return 2;
	}

	/** 1 = all refs match, 0 = unknown (a target has no name yet), -1 = mismatch. */
	private int refState(Address entry, FlirtSignature.Module m) {
		int state = 1;
		Listing listing = program.getListing();
		for (FlirtSignature.Ref r : m.refs()) {
			Address at;
			try {
				at = entry.addNoWrap(r.offset);
			}
			catch (AddressOverflowException e) {
				return -1;
			}
			CodeUnit cu = listing.getCodeUnitContaining(at);
			if (cu == null) return -1;
			Reference[] refs = cu.getReferencesFrom();
			if (refs.length == 0) return 0;
			boolean any = false, unknown = false;
			for (Reference ref : refs) {
				Address t = ref.getToAddress();
				Function tf = program.getFunctionManager().getFunctionAt(t);
				if (tf != null && tf.isThunk()) tf = tf.getThunkedFunction(true);
				Symbol sym = tf != null ? tf.getSymbol()
						: program.getSymbolTable().getPrimarySymbol(t);
				if (sym == null || sym.getSource() == SourceType.DEFAULT) {
					unknown = true;
					continue;
				}
				String have = tf != null ? tf.getName(true) : sym.getName(true);
				if (have.equals(r.name) || sym.getName().equals(r.name) || have.endsWith(r.name)) {
					any = true;
				}
			}
			if (!any) {
				if (unknown) state = 0;
				else return -1;
			}
		}
		return state;
	}

	private void name(Address entry, FlirtSignature.Module m) {
		SymbolTable st = program.getSymbolTable();
		String lib = m.signature().library.isEmpty() ? m.signature().file.getName()
				: m.signature().library;
		for (FlirtSignature.Public p : m.publics()) {
			if (FlirtSignature.isPlaceholder(p.name)) {
				// '?' / empty names mark nameless modules in some .sig files: never apply them
				stats.placeholders++;
				log(entry, "SKIPPED placeholder name '" + p.name + "' (" + m.signature().file.getName() + ")");
				continue;
			}
			Address a;
			try {
				a = entry.addNoWrap(p.offset);
			}
			catch (AddressOverflowException e) {
				continue;
			}
			if (p.offset != 0) {
				try {
					Symbol s = st.createLabel(a, p.name, SourceType.ANALYSIS);
					if (!p.local) s.setPrimary();
				}
				catch (Exception e) {
					log(a, "FAILED label " + p.name + ": " + e.getMessage());
				}
				continue;
			}
			Function f = program.getFunctionManager().getFunctionAt(a);
			if (f == null) f = createFunction(a);
			if (f == null) continue;
			Symbol fs = f.getSymbol();
			String cur = f.getName();
			SourceType src = fs.getSource();
			boolean fidConflict = cfg.resolveFidConflicts && cur.startsWith(FID_CONFLICT);
			if (src.isHigherPriorityThan(SourceType.ANALYSIS) && !fidConflict) {
				stats.keptUser++;
				log(a, "KEPT " + cur + " (" + src + "; sig: " + p.name + ")");
				continue;
			}
			if (cur.equals(p.name)) {
				stats.confirmed++;
				log(a, "CONFIRMED " + p.name);
				continue;
			}
			if (src == SourceType.ANALYSIS && !fidConflict && !cfg.replaceAnalysisNames) {
				stats.keptAnalysis++;
				log(a, "DIFFERS kept " + cur + " (sig: " + p.name + ")");
				if (cfg.bookmarks) bookmark(a, "Differs from existing name: " + p.name);
				continue;
			}
			try {
				if (fidConflict) clearFidConflict(a);
				for (Symbol s : st.getSymbols(a)) {
					if (s.getSymbolType() == SymbolType.LABEL && s.getName().equals(p.name)) {
						s.delete();
					}
				}
				f.setName(p.name, SourceType.ANALYSIS);
				changed.add(a);
				if (fidConflict) {
					stats.fidResolved++;
					log(a, "FID-RESOLVED " + p.name + " (was " + cur + ")");
				}
				else {
					stats.named++;
					log(a, (src == SourceType.DEFAULT ? "" : "REPLACED " + cur + " -> ") + p.name);
				}
				if (cfg.comments) {
					String c = "FLIRT: " + lib;
					String old = f.getComment();
					if (old == null || !old.contains("FLIRT:")) {
						f.setComment(old == null ? c : old + "\n" + c);
					}
				}
			}
			catch (Exception e) {
				log(a, "FAILED " + p.name + ": " + e.getMessage());
			}
		}
	}

	/** Removes Function ID's alternative labels and its conflict bookmark at an entry. */
	private void clearFidConflict(Address a) {
		SymbolTable st = program.getSymbolTable();
		for (Symbol s : st.getSymbols(a)) {
			if (s.getSymbolType() == SymbolType.LABEL && s.getSource() == SourceType.ANALYSIS) {
				s.delete();
			}
		}
		BookmarkManager bm = program.getBookmarkManager();
		Bookmark b = bm.getBookmark(a, BookmarkType.ANALYSIS, FID_CONFLICT_BOOKMARK);
		if (b != null) bm.removeBookmark(b);
	}

	private Function createFunction(Address a) {
		if (program.getListing().getInstructionAt(a) == null) {
			new DisassembleCommand(a, null, true).applyTo(program, monitor);
		}
		CreateFunctionCmd cmd = new CreateFunctionCmd(a);
		if (!cmd.applyTo(program, monitor)) return null;
		return program.getFunctionManager().getFunctionAt(a);
	}

	private void bookmark(Address a, String text) {
		program.getBookmarkManager().setBookmark(a, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY, text);
	}

	private void log(Address a, String s) {
		if (report != null) report.println((a == null ? "#" : a.toString()) + "\t" + s);
	}
}
