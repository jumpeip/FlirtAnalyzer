package flirt;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * An IDA FLIRT signature file (.sig, versions 5-10, plain or compressed): header, pattern tree
 * and module matching. Parsed files are cached by path, size and modification time.
 */
public class FlirtSignature {

	// IDA processor ids (header "arch") that have a Ghidra processor of the given name.
	private static final Map<Integer, String> ARCH = Map.of(0, "x86", 7, "68000", 12, "MIPS",
		13, "ARM", 15, "PowerPC");

	public static final int APP_32BIT = 0x0100, APP_64BIT = 0x0200;
	static final int FEATURE_COMPRESSED = 0x10;

	/** Bytes read at each candidate entry: 32 pattern bytes, up to 255 crc bytes, tail bytes. */
	public static final int READ = 32 + 0xFF + 0x400;

	// ---------------------------------------------------------------- model
	static class Node {
		byte[] bytes;
		boolean[] variant;
		final List<Node> children = new ArrayList<>();
		List<Module> modules;   // non-null for leaves
		int fixed;
	}

	public static class Public {
		public final long offset;
		public final String name;
		public final boolean local;

		Public(long offset, String name, boolean local) {
			this.offset = offset;
			this.name = name;
			this.local = local;
		}
	}

	public static class Ref {
		public final long offset;
		public final String name;

		Ref(long offset, String name) {
			this.offset = offset;
			this.name = name;
		}
	}

	public static class Module {
		int crcLen, crc;
		long length;
		final List<Public> publics = new ArrayList<>();
		final List<long[]> tails = new ArrayList<>();
		final List<Ref> refs = new ArrayList<>();
		int pathFixed;
		FlirtSignature sig;

		public int specificity() {
			return pathFixed + crcLen + tails.size() + 2 * refs.size();
		}

		public String name() {
			for (Public p : publics) {
				if (p.offset == 0) return p.name;
			}
			return publics.isEmpty() ? "?" : publics.get(0).name;
		}

		public List<Public> publics() {
			return publics;
		}

		public List<Ref> refs() {
			return refs;
		}

		public FlirtSignature signature() {
			return sig;
		}
	}

	// ---------------------------------------------------------------- header
	public final File file;
	public final int version;
	public final int arch;
	public final int fileTypes, osTypes, appTypes, features;
	public final String library;
	private Node root;
	private int moduleCount;

	private FlirtSignature(File file, byte[] all) throws IOException {
		if (all.length < 37 ||
			!new String(all, 0, 6, StandardCharsets.ISO_8859_1).equals("IDASGN")) {
			throw new IOException(file + ": not an IDA signature file");
		}
		this.file = file;
		version = all[6] & 0xff;
		if (version < 5 || version > 10) {
			throw new IOException(file + ": unsupported .sig version " + version);
		}
		arch = all[7] & 0xff;
		fileTypes = le(all, 8, 4);
		osTypes = le(all, 12, 2);
		appTypes = le(all, 14, 2);
		features = le(all, 16, 2);
		int libLen = all[34] & 0xff;
		int p = 37;
		if (version >= 6) p += 4;
		if (version >= 8) p += 2;
		if (version >= 10) p += 2;
		if (p + libLen > all.length) throw new IOException(file + ": truncated header");
		library = new String(all, p, libLen, StandardCharsets.ISO_8859_1);
	}

	private static int le(byte[] b, int off, int n) {
		int v = 0;
		for (int i = n - 1; i >= 0; i--) v = (v << 8) | (b[off + i] & 0xff);
		return v;
	}

	/** Ghidra processor name for the header's arch, or null when unknown. */
	public String processorName() {
		return ARCH.get(arch);
	}

	/** Whether the header allows this processor and pointer size (unknown values allow all). */
	public boolean isCompatible(String processor, int pointerSize) {
		String want = processorName();
		if (want != null && !want.equalsIgnoreCase(processor)) return false;
		int bits = appTypes & (APP_32BIT | APP_64BIT);
		if (bits == APP_32BIT && pointerSize == 8) return false;
		if (bits == APP_64BIT && pointerSize == 4) return false;
		return true;
	}

	public int moduleCount() {
		ensureTree();
		return moduleCount;
	}

	public String displayName() {
		return file.getName() + (library.isEmpty() ? "" : " (" + library + ")");
	}

	@Override
	public String toString() {
		return displayName();
	}

	// ---------------------------------------------------------------- loading / cache
	private static final Map<String, Object[]> CACHE = new HashMap<>(); // path -> {stamp, sig}

	/** Header only (cheap); the pattern tree is parsed the first time it is needed. */
	public static synchronized FlirtSignature load(File f) throws IOException {
		String key = f.getCanonicalPath();
		String stamp = f.length() + ":" + f.lastModified();
		Object[] hit = CACHE.get(key);
		if (hit != null && hit[0].equals(stamp)) return (FlirtSignature) hit[1];
		FlirtSignature s = new FlirtSignature(f, Files.readAllBytes(f.toPath()));
		CACHE.put(key, new Object[] { stamp, s });
		return s;
	}

	private synchronized void ensureTree() {
		if (root != null) return;
		try {
			byte[] all = Files.readAllBytes(file.toPath());
			int p = 37;
			if (version >= 6) p += 4;
			if (version >= 8) p += 2;
			if (version >= 10) p += 2;
			p += all[34] & 0xff;
			byte[] body = Arrays.copyOfRange(all, p, all.length);
			if ((features & FEATURE_COMPRESSED) != 0) body = inflate(body, version >= 7);
			Rd r = new Rd(body);
			Node n = new Node();
			n.bytes = new byte[0];
			n.variant = new boolean[0];
			int[] count = { 0 };
			readTree(r, n, 0, count);
			moduleCount = count[0];
			root = n;
		}
		catch (IOException e) {
			throw new UncheckedIOException(file + ": " + e.getMessage(), e);
		}
	}

	// ---------------------------------------------------------------- parser
	static class Rd {
		final byte[] d;
		int p;

		Rd(byte[] d) {
			this.d = d;
		}

		int u8() throws IOException {
			if (p >= d.length) throw new EOFException("truncated signature data");
			return d[p++] & 0xff;
		}

		int be16() throws IOException {
			return (u8() << 8) | u8();
		}

		long be32() throws IOException {
			return ((long) be16() << 16) | be16();
		}

		int max2() throws IOException {
			int r = u8();
			return (r & 0x80) != 0 ? ((r & 0x7f) << 8) | u8() : r;
		}

		long multi() throws IOException {
			int r = u8();
			if ((r & 0x80) != 0x80) return r;
			if ((r & 0xc0) != 0xc0) return ((r & 0x7f) << 8) | u8();
			if ((r & 0xe0) != 0xe0) return ((long) (r & 0x3f) << 24) | ((long) u8() << 16) | be16();
			return be32();
		}
	}

	static byte[] inflate(byte[] in, boolean zlibHeader) throws IOException {
		for (boolean nowrap : new boolean[] { !zlibHeader, zlibHeader }) {
			Inflater inf = new Inflater(nowrap);
			inf.setInput(in);
			ByteArrayOutputStream bo = new ByteArrayOutputStream(in.length * 4);
			byte[] tmp = new byte[65536];
			try {
				while (!inf.finished()) {
					int n = inf.inflate(tmp);
					if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
					bo.write(tmp, 0, n);
				}
				if (bo.size() > 0) return bo.toByteArray();
			}
			catch (DataFormatException e) {
				// try the other framing
			}
			finally {
				inf.end();
			}
		}
		throw new IOException("cannot decompress signature body");
	}

	private void readTree(Rd r, Node node, int fixed, int[] count) throws IOException {
		long n = r.multi();
		if (n == 0) {
			node.modules = readLeaf(r, fixed);
			count[0] += node.modules.size();
			return;
		}
		for (long i = 0; i < n; i++) {
			Node c = new Node();
			int len = r.u8();
			long mask;
			if (len < 0x10) mask = r.max2();
			else if (len <= 0x20) mask = r.multi();
			else mask = (r.multi() << 32) | r.multi();
			c.bytes = new byte[len];
			c.variant = new boolean[len];
			int fx = 0;
			for (int k = 0; k < len; k++) {
				if ((mask & (1L << (len - 1 - k))) != 0) {
					c.variant[k] = true;
				}
				else {
					c.bytes[k] = (byte) r.u8();
					fx++;
				}
			}
			c.fixed = fixed + fx;
			node.children.add(c);
			readTree(r, c, c.fixed, count);
		}
	}

	private List<Module> readLeaf(Rd r, int pathFixed) throws IOException {
		List<Module> out = new ArrayList<>();
		int v = version;
		int flags;
		do {
			int crcLen = r.u8();
			int crc = r.be16();
			do {
				Module m = new Module();
				m.crcLen = crcLen;
				m.crc = crc;
				m.pathFixed = pathFixed;
				m.sig = this;
				m.length = v >= 9 ? r.multi() : r.max2();
				long off = 0;
				do {
					off += v >= 9 ? r.multi() : r.max2();
					int c = r.u8();
					int fl = 0;
					if (c < 0x20) {
						fl = c;
						c = r.u8();
					}
					StringBuilder name = new StringBuilder();
					while (c >= 0x20) {
						name.append((char) c);
						c = r.u8();
					}
					flags = c;
					m.publics.add(new Public(off, clean(name.toString()), (fl & 2) != 0));
				}
				while ((flags & 0x01) != 0);
				if ((flags & 0x02) != 0) {
					int cnt = v >= 8 ? r.u8() : 1;
					for (int i = 0; i < cnt; i++) {
						long o = v >= 9 ? r.multi() : r.max2();
						m.tails.add(new long[] { o, r.u8() });
					}
				}
				if ((flags & 0x04) != 0) {
					int cnt = v >= 8 ? r.u8() : 1;
					for (int i = 0; i < cnt; i++) {
						long o = v >= 9 ? r.multi() : r.max2();
						long ln = r.u8();
						if (ln == 0) ln = r.multi();
						byte[] nm = new byte[(int) ln];
						for (int k = 0; k < ln; k++) nm[k] = (byte) r.u8();
						String name = new String(nm, StandardCharsets.ISO_8859_1);
						if (name.endsWith("\0")) {
							o = -o;
							name = name.substring(0, name.length() - 1);
						}
						m.refs.add(new Ref(o, clean(name)));
					}
				}
				out.add(m);
			}
			while ((flags & 0x08) != 0);
		}
		while ((flags & 0x10) != 0);
		return out;
	}

	/** True for names that only stand in for a nameless module ("", "?", "??"...). */
	public static boolean isPlaceholder(String n) {
		return n == null || n.isBlank() || n.chars().allMatch(c -> c == '?');
	}

	static String clean(String n) {
		StringBuilder sb = new StringBuilder(n.length());
		for (char c : n.toCharArray()) {
			sb.append(Character.isWhitespace(c) || c < 0x20 ? '_' : c);
		}
		return sb.toString();
	}

	// ---------------------------------------------------------------- matching
	static int crc16(byte[] d, int off, int n) {
		int crc = 0xFFFF;
		for (int i = 0; i < n; i++) {
			int b = d[off + i] & 0xff;
			for (int k = 0; k < 8; k++) {
				if (((crc ^ b) & 1) != 0) crc = (crc >>> 1) ^ 0x8408;
				else crc >>>= 1;
				b >>>= 1;
			}
		}
		crc = ~crc & 0xFFFF;
		return ((crc << 8) | (crc >>> 8)) & 0xFFFF;
	}

	/**
	 * Modules whose pattern, crc and tail bytes match the bytes at a function entry
	 * (reference names are not checked here).
	 */
	public List<Module> match(byte[] buf, int avail) {
		ensureTree();
		List<Module> out = new ArrayList<>();
		collect(root, buf, avail, 0, out);
		return out;
	}

	private static void collect(Node node, byte[] buf, int avail, int pos, List<Module> out) {
		for (Node c : node.children) {
			int len = c.bytes.length;
			boolean ok = true;
			for (int k = 0; k < len; k++) {
				if (c.variant[k]) continue;
				int i = pos + k;
				if (i >= avail || buf[i] != c.bytes[k]) {
					ok = false;
					break;
				}
			}
			if (!ok) continue;
			if (c.modules != null) {
				for (Module m : c.modules) {
					if (moduleBytesMatch(m, buf, avail)) out.add(m);
				}
			}
			else {
				collect(c, buf, avail, pos + len, out);
			}
		}
	}

	private static boolean moduleBytesMatch(Module m, byte[] buf, int avail) {
		if (m.crcLen > 0) {
			if (32 + m.crcLen > avail) return false;
			if (crc16(buf, 32, m.crcLen) != m.crc) return false;
		}
		for (long[] t : m.tails) {
			long i = 32 + m.crcLen + t[0];
			if (i >= avail || (buf[(int) i] & 0xff) != t[1]) return false;
		}
		return true;
	}
}
