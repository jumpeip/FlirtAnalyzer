package flirt;

import java.io.*;
import java.util.*;

import generic.jar.ResourceFile;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.framework.preferences.Preferences;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Applies IDA FLIRT signature files during auto-analysis. Runs right after Function ID so that
 * reference checks can use FID's names, FID conflicts can be resolved, and the short functions
 * FID skips get named.
 */
public class FlirtAnalyzer extends AbstractAnalyzer {

	static final String NAME = "FLIRT Signatures";
	static final String DESCRIPTION =
		"Names library functions with IDA FLIRT signature files (.sig). Signatures come from " +
			"the bundled set, the user signature folder and any extra locations given here; " +
			"the best-matching ones for the program are picked automatically.";

	static final String OPT_BUNDLED = "Use bundled signatures";
	static final String OPT_LOCATIONS = "Signature locations";
	static final String OPT_SELECTION = "Signature selection";
	static final String OPT_MIN = "Minimum matches";
	static final String OPT_REPLACE = "Replace other analysis names";
	static final String OPT_FID = "Resolve Function ID conflicts";
	static final String OPT_CALLS = "Create functions at call targets";
	static final String OPT_BOOKMARKS = "Bookmark ambiguous/differing matches";
	static final String OPT_COMMENTS = "Add library comment";
	static final String OPT_REPORT = "Report file";

	/** Program property recording which signatures were applied. */
	static final String PROP = "FLIRT Signatures Applied";
	/** Program property: file names of the chosen signatures (reused by partial runs). */
	static final String PROP_FILES = "FLIRT Signature Files";

	private boolean useBundled = true;
	private String locations = defaultUserDir().getPath();
	private String reportPath = "";
	private final FlirtApplier.Settings cfg = new FlirtApplier.Settings();

	public FlirtAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setSupportsOneTimeAnalysis();
		loadUserDefaults();
		// Function ID runs at FUNCTION_ID_ANALYSIS.before(): come straight after it
		setPriority(AnalysisPriority.FUNCTION_ID_ANALYSIS);
	}

	static File defaultUserDir() {
		return new File(Application.getUserSettingsDirectory(), "flirt_signatures");
	}

	static File bundledDir() {
		try {
			ResourceFile root = Application.getModuleContainingClass(FlirtAnalyzer.class);
			if (root != null) {
				ResourceFile d = new ResourceFile(new ResourceFile(root, "data"), "sigs");
				if (d.isDirectory()) return d.getFile(false);
			}
		}
		catch (Exception e) {
			// fall through: not running from an installed module
		}
		return null;
	}

	// ---------------------------------------------------------------- signature discovery
	List<File> signatureFiles() {
		List<File> roots = new ArrayList<>();
		if (useBundled) {
			File b = bundledDir();
			if (b != null) roots.add(b);
		}
		for (String p : locations.split("[;" + File.pathSeparator + "]")) {
			if (!p.isBlank()) roots.add(new File(p.trim()));
		}
		Set<File> out = new LinkedHashSet<>();
		for (File r : roots) scan(r, out, 0);
		return new ArrayList<>(out);
	}

	private static void scan(File f, Set<File> out, int depth) {
		if (f.isFile()) {
			if (f.getName().toLowerCase().endsWith(".sig")) out.add(f.getAbsoluteFile());
			return;
		}
		File[] kids = f.listFiles();
		if (kids == null || depth > 4) return;
		Arrays.sort(kids);
		for (File k : kids) scan(k, out, depth + 1);
	}

	List<FlirtSignature> compatible(Program program, MessageLog log) {
		String proc = program.getLanguage().getProcessor().toString();
		int ptr = program.getDefaultPointerSize();
		List<FlirtSignature> out = new ArrayList<>();
		for (File f : signatureFiles()) {
			try {
				FlirtSignature s = FlirtSignature.load(f);
				if (s.isCompatible(proc, ptr)) out.add(s);
			}
			catch (IOException e) {
				if (log != null) log.appendMsg(NAME + ": skipped " + f + ": " + e.getMessage());
			}
		}
		return out;
	}

	// ---------------------------------------------------------------- analyzer
	@Override
	public boolean getDefaultEnablement(Program program) {
		return !compatible(program, null).isEmpty();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return !program.getMemory().getExecuteSet().isEmpty() ||
			!program.getMemory().getLoadedAndInitializedAddressSet().isEmpty();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<FlirtSignature> sigs = compatible(program, log);
		if (sigs.isEmpty()) {
			Msg.info(this, NAME + ": no compatible signature files for " +
				program.getLanguageID());
			return false;
		}
		// Called again when later analysis adds memory: like Function ID, only a call that
		// covers the whole executable chooses signatures; partial calls reuse that choice.
		boolean full = isFullExecutable(program, set);
		if (!full) {
			Set<String> prior = new HashSet<>(Arrays.asList(
				program.getOptions(Program.PROGRAM_INFO).getString(PROP_FILES, "").split(";")));
			sigs.removeIf(sg -> !prior.contains(sg.file.getName()));
			if (sigs.isEmpty()) return true;
		}
		PrintWriter report = null;
		try {
			FlirtApplier ap = new FlirtApplier(program, cfg, monitor, null);
			var cands = ap.candidates(set);
			if (cands.isEmpty()) return true;
			if (!reportPath.isBlank()) {
				report = new PrintWriter(new FileWriter(reportPath, true));
				report.println("# " + program.getName() + "  " + program.getExecutablePath() +
					(full ? "" : "  (partial: " + set.getNumAddresses() + " addresses)"));
				ap = new FlirtApplier(program, cfg, monitor, report);
				ap.candidates(set);
			}
			List<FlirtSignature> chosen = full ? ap.select(sigs, cands) : sigs;
			if (chosen.isEmpty()) {
				Msg.info(this, NAME + ": no signature reached " + cfg.minMatches +
					" matches (" + sigs.size() + " tried)");
				if (report != null) report.println("# no signature selected");
				return true;
			}
			ap.apply(chosen, cands);
			String msg = NAME + ": " + ap.stats;
			Msg.info(this, msg);
			log.appendMsg(msg);
			if (report != null) report.println("# " + msg);
			record(program, ap.stats, chosen);
			if (!ap.changed.isEmpty()) {
				// names can change no-return / calling-convention handling (same as Function ID)
				AutoAnalysisManager.getAnalysisManager(program).functionModifierChanged(ap.changed);
			}
			return true;
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": cannot write report " + reportPath + ": " + e.getMessage());
			return false;
		}
		catch (UncheckedIOException e) {
			log.appendMsg(NAME + ": " + e.getMessage());
			return false;
		}
		finally {
			if (report != null) report.close();
		}
	}

	private static boolean isFullExecutable(Program program, AddressSetView set) {
		AddressSetView exec = program.getMemory().getExecuteSet();
		if (!exec.isEmpty()) return set.contains(exec);
		return set.contains(program.getMemory().getLoadedAndInitializedAddressSet());
	}

	private static void record(Program program, FlirtApplier.Stats stats,
			List<FlirtSignature> chosen) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		String prev = info.getString(PROP, "");
		String now = String.join(", ", stats.applied);
		info.setString(PROP, prev.isEmpty() ? now : prev + "; " + now);
		Set<String> files = new LinkedHashSet<>();
		for (String f : info.getString(PROP_FILES, "").split(";")) {
			if (!f.isEmpty()) files.add(f);
		}
		for (FlirtSignature sg : chosen) files.add(sg.file.getName());
		info.setString(PROP_FILES, String.join(";", files));
	}

	// ---------------------------------------------------------------- options
	@Override
	public void registerOptions(Options options, Program program) {
		File b = bundledDir();
		options.registerOption(OPT_BUNDLED, useBundled, null,
			"Apply the signatures shipped with the extension" +
				(b != null ? " (" + b + ")" : "") + ".");
		options.registerOption(OPT_LOCATIONS, locations, null,
			"Signature files or folders (searched recursively), separated by ';'. The default " +
				"is the per-user folder " + defaultUserDir() + " - drop .sig files there.");
		options.registerOption(OPT_SELECTION, cfg.selection, null,
			"Best match: only the signature that matches most functions. Best match + gap " +
				"fill: then every other signature that matches at least 'Minimum matches' " +
				"(and 5% of the best) functions the earlier ones did not. All: every signature " +
				"with at least 'Minimum matches' hits.");
		options.registerOption(OPT_MIN, cfg.minMatches, null,
			"Functions a signature must match before it is applied.");
		options.registerOption(OPT_REPLACE, cfg.replaceAnalysisNames, null,
			"Rename functions that another analyzer (e.g. Function ID) already named when the " +
				"signature gives a different name. User and imported names are never changed.");
		options.registerOption(OPT_FID, cfg.resolveFidConflicts, null,
			"Replace FID_conflict names (and Function ID's alternative labels) with a unique " +
				"FLIRT match.");
		options.registerOption(OPT_CALLS, cfg.callTargets, null,
			"Also try call targets that are not functions yet; a match creates the function.");
		options.registerOption(OPT_BOOKMARKS, cfg.bookmarks, null,
			"Add 'FLIRT' analysis bookmarks for ambiguous matches and for matches that " +
				"disagree with an existing analysis name.");
		options.registerOption(OPT_COMMENTS, cfg.comments, null,
			"Add a 'FLIRT: <library>' function comment to every named function.");
		options.registerOption(OPT_REPORT, reportPath, null,
			"Optional text file; one line per matched function is appended (address, action, " +
				"name).");
	}

	// Ghidra keeps analysis options per program, so a value set in one program is not seen by the
	// next import. The last values set are also kept as user preferences and used as the
	// defaults that new programs start from (all options except the per-run report file).
	private static final String PREF = "FlirtAnalyzer.";

	private static String pref(String opt) {
		return Preferences.getProperty(PREF + opt);
	}

	private void loadUserDefaults() {
		try {
			String v;
			if ((v = pref(OPT_BUNDLED)) != null) useBundled = Boolean.parseBoolean(v);
			if ((v = pref(OPT_LOCATIONS)) != null) locations = v;
			if ((v = pref(OPT_SELECTION)) != null) cfg.selection = Enum.valueOf(
				cfg.selection.getDeclaringClass(), v);
			if ((v = pref(OPT_MIN)) != null) cfg.minMatches = Integer.parseInt(v);
			if ((v = pref(OPT_REPLACE)) != null) cfg.replaceAnalysisNames = Boolean.parseBoolean(v);
			if ((v = pref(OPT_FID)) != null) cfg.resolveFidConflicts = Boolean.parseBoolean(v);
			if ((v = pref(OPT_CALLS)) != null) cfg.callTargets = Boolean.parseBoolean(v);
			if ((v = pref(OPT_BOOKMARKS)) != null) cfg.bookmarks = Boolean.parseBoolean(v);
			if ((v = pref(OPT_COMMENTS)) != null) cfg.comments = Boolean.parseBoolean(v);
		}
		catch (Exception e) {
			Msg.warn(this, "FLIRT: ignoring bad saved option: " + e.getMessage());
		}
	}

	private void saveUserDefaults() {
		Map<String, String> now = new LinkedHashMap<>();
		now.put(OPT_BUNDLED, String.valueOf(useBundled));
		now.put(OPT_LOCATIONS, locations);
		now.put(OPT_SELECTION, cfg.selection.name());
		now.put(OPT_MIN, String.valueOf(cfg.minMatches));
		now.put(OPT_REPLACE, String.valueOf(cfg.replaceAnalysisNames));
		now.put(OPT_FID, String.valueOf(cfg.resolveFidConflicts));
		now.put(OPT_CALLS, String.valueOf(cfg.callTargets));
		now.put(OPT_BOOKMARKS, String.valueOf(cfg.bookmarks));
		now.put(OPT_COMMENTS, String.valueOf(cfg.comments));
		boolean changed = false;
		for (Map.Entry<String, String> e : now.entrySet()) {
			if (!e.getValue().equals(pref(e.getKey()))) {
				Preferences.setProperty(PREF + e.getKey(), e.getValue());
				changed = true;
			}
		}
		if (changed) Preferences.store();
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		useBundled = options.getBoolean(OPT_BUNDLED, useBundled);
		locations = options.getString(OPT_LOCATIONS, locations);
		cfg.selection = options.getEnum(OPT_SELECTION, cfg.selection);
		cfg.minMatches = options.getInt(OPT_MIN, cfg.minMatches);
		cfg.replaceAnalysisNames = options.getBoolean(OPT_REPLACE, cfg.replaceAnalysisNames);
		cfg.resolveFidConflicts = options.getBoolean(OPT_FID, cfg.resolveFidConflicts);
		cfg.callTargets = options.getBoolean(OPT_CALLS, cfg.callTargets);
		cfg.bookmarks = options.getBoolean(OPT_BOOKMARKS, cfg.bookmarks);
		cfg.comments = options.getBoolean(OPT_COMMENTS, cfg.comments);
		reportPath = options.getString(OPT_REPORT, reportPath);
		saveUserDefaults();
	}
}
