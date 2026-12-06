// Test helper (-preScript): registers and activates a Function ID database for this run.
// args: fidb:<file.fidb>   (only use with a throwaway settings dir: the registration persists)
//@category FLIRT
import java.io.File;
import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;

public class FlirtTestFidAttach extends GhidraScript {
	@Override
	protected void run() throws Exception {
		File db = new File(getScriptArgs()[0].substring(5));
		FidFile f = FidFileManager.getInstance().addUserFidFile(db);
		f.setActive(true);
		println("FlirtTestFidAttach: registered " + db);
	}
}
