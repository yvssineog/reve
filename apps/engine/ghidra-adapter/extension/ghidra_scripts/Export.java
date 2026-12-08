// Export the analyzed program currently open in Ghidra as a reve.engine.v1.Program.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.EolComments;
import ghidra.app.util.viewer.field.EolExtraCommentsOption;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.util.template.TemplateSimplifier;
import ghidra.app.util.viewer.field.CommentUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import com.google.protobuf.ByteString;
import generic.concurrent.QCallback;
import reve.engine.v1.Engine;

import java.io.BufferedOutputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class Export extends GhidraScript {
	private static final int DECOMPILATION_TIMEOUT_SECONDS = 30;
	private static final String ORDINAL_PREFIX = "Ordinal_";
	// EolCommentFieldFactory's registered "Maximum Lines", EolCommentFieldFactory.java 97 in
	// Ghidra 12.2, and BrowserCodeUnitFormatOptions' "Follow Read or Indirect Pointer
	// References", BrowserCodeUnitFormatOptions.java 139.
	private static final int EOL_LINES = 6;
	private static final boolean OPERANDS_FOLLOW_POINTERS = true;
	private static final EolExtraCommentsOption EOL_EXTRA = new EolExtraCommentsOption();
	// Sentinel for cached non-string targets, compared by identity so no real string matches it.
	private static final String NO_STRING = new String();
	// ProgramStartingLocationOptions.DEFAULT_STARTING_SYMBOLS, which is private:
	// ProgramStartingLocationOptions.java 62-63 in Ghidra 12.2.
	private static final List<String> STARTING_SYMBOLS = List.of(
		"main.main", "main", "wmain", "WinMain", "wWinMain", "DriverEntry", "libc_start_main",
		"WinMainStartup", "start", "entry");
	private static final List<String> STARTING_PREFIXES = List.of("", "_", "__");

	@Override
	public void run() throws Exception {
		if (currentProgram == null) {
			throw new IllegalStateException("No program is open in Ghidra.");
		}

		String[] args = getScriptArgs();
		if (args.length != 1 || args[0].isBlank()) {
			throw new IllegalArgumentException("Usage: Export.java <output.pb>");
		}

		Path outputPath = Paths.get(args[0]).toAbsolutePath().normalize();
		Path parent = outputPath.getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}

		Engine.Program exported = collectProgram(currentProgram);
		try (OutputStream output = new BufferedOutputStream(Files.newOutputStream(outputPath), 1 << 16)) {
			exported.writeTo(output);
		}

		println("EXPORT_OK: " + outputPath + " (" + exported.getFunctionsCount() + " functions)");
	}

	protected Engine.Program collectProgram(Program program) throws Exception {
		Language language = program.getLanguage();
		AddressSpace defaultSpace = language.getDefaultSpace();
		String format = program.getExecutableFormat();

		Engine.Program.Builder result = Engine.Program.newBuilder()
			.setName(program.getName())
			.setFormat(format == null ? "" : format)
			.setArchitecture(program.getLanguageID().toString())
			.setAddressSizeBits(program.getDefaultPointerSize() * Byte.SIZE);

		List<Function> functions = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			functions.add(function);
		}

		Map<Address, Engine.Decompilation> decompilations = decompile(program, functions.iterator());

		Map<Long, Integer> namespaces = addNamespaces(functions, result);
		TemplateSimplifier simplifier = new TemplateSimplifier();
		Listing listing = program.getListing();
		ReferenceManager references = program.getReferenceManager();
		Map<Address, String> stringPreviews = new HashMap<>();
		AddressSet code = new AddressSet();
		for (Function function : functions) {
			monitor.checkCancelled();
			AddressSetView body = function.getBody();
			code.add(body);
			result.addFunctions(collectFunction(
				function, body, listing, references, defaultSpace, namespaces, simplifier,
				stringPreviews, decompilations.get(function.getEntryPoint())));
		}
		addReferences(program, functions, code, result);
		result.addAllLibraries(libraries(program));
		Address start = startAddress(program);
		if (start != null) {
			result.setStart(start.getUnsignedOffset());
		}
		return result.addAllBookmarks(bookmarks(program)).build();
	}

	private void addReferences(
			Program program, List<Function> functions, AddressSet code, Engine.Program.Builder result)
			throws CancelledException {
		ReferenceManager manager = program.getReferenceManager();
		List<Reference> found = new ArrayList<>();
		Set<AddressSpace> seenSpaces = new HashSet<>();
		for (Address to : manager.getReferenceDestinationIterator(code, true)) {
			monitor.checkCancelled();
			for (Reference reference : manager.getReferencesTo(to)) {
				Address from = reference.getFromAddress();
				if (reference.isEntryPointReference()) {
					found.add(reference);
				} else if (from.isMemoryAddress()) {
					found.add(reference);
					AddressSpace space = from.getAddressSpace();
					if (space.showSpaceName()) {
						seenSpaces.add(space);
					}
				}
			}
		}
		List<AddressSpace> spaces = new ArrayList<>(seenSpaces);
		Collections.sort(spaces);
		Map<AddressSpace, Integer> spaceIndex = new HashMap<>(spaces.size() * 2);
		for (int i = 0; i < spaces.size(); i++) {
			spaceIndex.put(spaces.get(i), i);
		}
		for (Reference reference : found) {
			Address from = reference.getFromAddress();
			Engine.Reference.Builder message = Engine.Reference.newBuilder()
				.setTo(reference.getToAddress().getUnsignedOffset())
				.setKind(referenceKind(reference.getReferenceType()));
			if (reference.isEntryPointReference()) {
				message.setEntryPoint(true);
			} else {
				message.setOperand(reference.getOperandIndex());
				AddressSpace space = from.getAddressSpace();
				if (space.showSpaceName()) {
					message.setSpaced(Engine.Spaced.newBuilder()
						.setSpace(spaceIndex.get(space))
						.setAddress(from.getUnsignedOffset()));
				} else {
					message.setAddress(from.getUnsignedOffset());
				}
			}
			result.addReferences(message);
		}
		for (Function function : functions) {
			monitor.checkCancelled();
			Address[] thunks = function.getFunctionThunkAddresses(false);
			if (thunks == null) {
				continue;
			}
			for (Address thunk : thunks) {
				result.addReferences(Engine.Reference.newBuilder()
					.setThunk(thunk.getUnsignedOffset())
					.setTo(function.getEntryPoint().getUnsignedOffset()));
			}
		}
		for (AddressSpace space : spaces) {
			result.addSpaces(space.getName());
		}
	}

	// Ghidra's Imports as its Symbol Tree builds them: the LIBRARY symbols in the global namespace
	// (ImportsCategoryNode), each holding what SymbolTable.getChildren gives for it, recursively
	// (SymbolNode.generateChildren), every list in the tree's order.
	// ponytail: Ghidra groups a category's children into OrganizationNodes past its Group
	// Threshold option (SymbolCategoryNode.generateChildren); both samples have 5 libraries. Group
	// them the same way once a binary passes it.
	protected List<Engine.Library> libraries(Program program) throws CancelledException {
		SymbolTable table = program.getSymbolTable();
		ExternalManager externals = program.getExternalManager();
		List<Symbol> libraries = new ArrayList<>();
		for (Symbol symbol : table.getSymbols(program.getGlobalNamespace())) {
			if (symbol.getSymbolType() == SymbolType.LIBRARY) {
				libraries.add(symbol);
			}
		}
		libraries.sort((a, b) -> compareNodes(a, b, externals));
		List<Engine.Library> result = new ArrayList<>();
		for (Symbol library : libraries) {
			monitor.checkCancelled();
			result.add(collectLibrary(library, table, externals));
		}
		return result;
	}

	// Every child, as SymbolNode.generateChildren makes a node for each (SymbolNode.java 52-70 in
	// Ghidra 12.2). A library's children sort as LibrarySymbolNode sorts them, a namespace's or
	// class's as any SymbolNode's.
	private Engine.Library collectLibrary(Symbol folder, SymbolTable table, ExternalManager externals)
			throws CancelledException {
		List<Symbol> children = new ArrayList<>();
		for (Symbol child : table.getChildren(folder)) {
			children.add(child);
		}
		children.sort(folder.getSymbolType() == SymbolType.LIBRARY
			? (a, b) -> compareInLibrary(a, b, externals)
			: (a, b) -> compareNodes(a, b, externals));
		Engine.Library.Builder result = Engine.Library.newBuilder().setName(folder.getName());
		for (Symbol child : children) {
			monitor.checkCancelled();
			ExternalLocation location = externals.getExternalLocation(child);
			SymbolType type = child.getSymbolType();
			if (location != null) {
				result.addEntries(Engine.LibraryEntry.newBuilder().setImport(collectImport(child, location)));
			} else if (type == SymbolType.NAMESPACE || type == SymbolType.CLASS) {
				result.addEntries(Engine.LibraryEntry.newBuilder()
					.setNamespace(collectLibrary(child, table, externals)));
			} else if (child.getAddress().isMemoryAddress()) {
				result.addEntries(Engine.LibraryEntry.newBuilder().setSymbol(Engine.LibrarySymbol.newBuilder()
					.setName(nodeName(child, externals))
					.setAddress(child.getAddress().getUnsignedOffset())));
			}
		}
		return result.build();
	}

	private Engine.Import collectImport(Symbol symbol, ExternalLocation location) {
		Engine.Import.Builder result = Engine.Import.newBuilder().setName(symbol.getName());
		String original = location.getOriginalImportedName();
		if (original != null) {
			result.setOriginal(original);
		}
		Function function = location.getFunction();
		Address[] thunks = function == null ? null : function.getFunctionThunkAddresses(true);
		if (thunks != null) {
			for (Address thunk : thunks) {
				result.addThunks(thunk.getUnsignedOffset());
			}
		}
		return result.build();
	}

	// What Ghidra's Symbol Tree writes for a symbol: SymbolNode.getNameFromBaseName, SymbolNode.java
	// 125-137 in Ghidra 12.2.
	private static String nodeName(Symbol symbol, ExternalManager externals) {
		String baseName = symbol.getName();
		if (symbol.isExternal()) {
			ExternalLocation external = externals.getExternalLocation(symbol);
			if (external != null) {
				String originalImportedName = external.getOriginalImportedName();
				if (originalImportedName != null) {
					return baseName + " / " + originalImportedName;
				}
			}
		}
		return baseName;
	}

	// The order Ghidra's Symbol Tree gives siblings: SymbolNode.compareTo, SymbolNode.java 297-320
	// in Ghidra 12.2. This and the two comparators below are copies, because the tree's classes
	// are Swing nodes that load theme icons, which a headless export shouldn't.
	private static int compareNodes(Symbol a, Symbol b, ExternalManager externals) {
		String name = nodeName(a, externals);
		String other = nodeName(b, externals);
		int nameCompare = name.compareToIgnoreCase(other);
		if (nameCompare != 0) {
			return nameCompare;
		}
		nameCompare = name.compareTo(other);
		if (nameCompare != 0) {
			return -nameCompare;
		}
		return compareSymbols(a, b);
	}

	// LibrarySymbolNode.CHILD_COMPARATOR and tryToCompareExternalLocationsByOrdinal,
	// LibrarySymbolNode.java 31 and 35-75 in Ghidra 12.2: two external labels named `Ordinal_<n>`
	// go by n. Symbol.getObject() is an ExternalLocation only for a label, not a function.
	private static int compareInLibrary(Symbol s1, Symbol s2, ExternalManager externals) {
		Integer result = tryToCompareExternalLocationsByOrdinal(s1, s2);
		if (result != null) {
			return result;
		}
		return compareNodes(s1, s2, externals);
	}

	private static Integer tryToCompareExternalLocationsByOrdinal(Symbol s1, Symbol s2) {
		Object so1 = s1.getObject();
		if (!(so1 instanceof ExternalLocation)) {
			return null;
		}

		Object so2 = s2.getObject();
		if (!(so2 instanceof ExternalLocation)) {
			return null;
		}

		String n1 = s1.getName();
		String n2 = s2.getName();
		if (n1.startsWith(ORDINAL_PREFIX) && n2.startsWith(ORDINAL_PREFIX)) {
			try {
				int ordinal1 = Integer.parseInt(n1.substring(ORDINAL_PREFIX.length()));
				int ordinal2 = Integer.parseInt(n2.substring(ORDINAL_PREFIX.length()));
				return Integer.compare(ordinal1, ordinal2);
			} catch (NumberFormatException notOrdinals) {
				return null;
			}
		}

		return null;
	}

	// SymbolTreeNode.SYMBOL_COMPARATOR, SymbolTreeNode.java 44-87 in Ghidra 12.2, including its
	// `(int)` cast of the id difference.
	private static int compareSymbols(Symbol s1, Symbol s2) {
		if (s1 == s2) {
			return 0;
		}
		if (s1 == null) {
			return 1;
		}
		if (s2 == null) {
			return -1;
		}

		int idCompare = (int) (s1.getID() - s2.getID());
		if (idCompare == 0) {
			return idCompare;
		}

		Address a1 = s1.getAddress();
		Address a2 = s2.getAddress();
		int result = a1.compareTo(a2);
		if (result != 0) {
			return result;
		}

		Namespace ns1 = s1.getParentNamespace();
		Namespace ns2 = s2.getParentNamespace();
		String path1 = ns1.getName(true);
		String path2 = ns2.getName(true);
		result = path1.compareTo(path2);
		if (result != 0) {
			return result;
		}

		return idCompare;
	}

	private Map<Long, Integer> addNamespaces(List<Function> functions, Engine.Program.Builder result) {
		Map<Long, Integer> index = new HashMap<>();
		for (Function function : functions) {
			ArrayDeque<Namespace> unseen = new ArrayDeque<>();
			for (Namespace namespace = function.getParentNamespace();
					namespace != null && !namespace.isGlobal() && !index.containsKey(namespace.getID());
					namespace = namespace.getParentNamespace()) {
				unseen.push(namespace);
			}
			for (Namespace namespace : unseen) {
				Engine.Namespace.Builder entry = Engine.Namespace.newBuilder().setName(namespace.getName());
				Namespace parentNamespace = namespace.getParentNamespace();
				Integer parent = parentNamespace == null ? null : index.get(parentNamespace.getID());
				if (parent != null) {
					entry.setParent(parent);
				}
				index.put(namespace.getID(), result.getNamespacesCount());
				result.addNamespaces(entry);
			}
		}
		return index;
	}

	// The text of Ghidra's plate field, or null where it draws its default box instead:
	// PlateFieldFactory.getCommentText (Ghidra 12.2, lines 212-223) and getField's blank test
	// (line 150).
	private static String plate(CodeUnit unit) {
		if (unit == null) {
			return null;
		}
		Stream<String> comments = Stream.empty();
		String[] plateComments = unit.getCommentAsArray(CommentType.PLATE);
		if (plateComments != null) {
			comments = Arrays.stream(plateComments);
		}
		List<String> offcutComments = CommentUtils.getOffcutComments(unit, CommentType.PLATE);
		Program program = unit.getProgram();
		String text = Stream.concat(comments, offcutComments.stream())
			.map(comment -> CommentUtils.getDisplayString(comment, program))
			.collect(Collectors.joining("\n"));
		return text.isBlank() ? null : text;
	}

	// Ghidra's Listing signature around the name, as FunctionSignatureFieldFactory.getField
	// (Ghidra 12.2, lines 92-217) writes it with the default options.
	private static Engine.Signature signature(Function function, TemplateSimplifier simplifier) {
		StringBuilder head = new StringBuilder();
		if (function.isInline()) {
			head.append(Function.INLINE + " ");
		}
		if (function.isThunk()) {
			head.append(Function.THUNK + " ");
		}
		if (function.hasNoReturn()) {
			head.append(Function.NORETURN + " ");
		}
		String returnTypeName = function.getReturn().getFormalDataType().getDisplayName();
		head.append(simplifier.simplify(returnTypeName) + " ");
		String callingConvention = function.getCallingConventionName();
		if (Function.DEFAULT_CALLING_CONVENTION_STRING.equals(callingConvention)) {
			PrototypeModel model = function.getCallingConvention();
			callingConvention = model != null ? model.getName() : Function.UNKNOWN_CALLING_CONVENTION_STRING;
		}
		if (callingConvention != null && !callingConvention.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING)) {
			head.append(callingConvention + " ");
		}

		Parameter[] params = function.getParameters();
		List<String> parameters = new ArrayList<>();
		for (Parameter param : params) {
			String dtName = simplifier.simplify(param.getFormalDataType().getDisplayName() + " ");
			parameters.add(dtName + param.getName());
		}
		if (function.hasVarArgs()) {
			parameters.add(FunctionSignature.VAR_ARGS_DISPLAY_STRING);
		}
		else if (params.length == 0 && function.getSignatureSource() != SourceType.DEFAULT) {
			parameters.add(FunctionSignature.VOID_PARAM_DISPLAY_STRING);
		}
		return Engine.Signature.newBuilder()
			.setHead(head.toString())
			.setParameters(String.join(", ", parameters))
			.build();
	}

	private static Engine.Reference.Kind referenceKind(RefType type) {
		try {
			return Engine.Reference.Kind.valueOf(type.getName());
		} catch (IllegalArgumentException newer) {
			return Engine.Reference.Kind.KIND_UNSPECIFIED;
		}
	}

	// The addresses of the user's Note bookmarks, ascending.
	private TreeSet<Long> bookmarks(Program program) {
		TreeSet<Long> addresses = new TreeSet<>(Long::compareUnsigned);
		Iterator<Bookmark> notes = program.getBookmarkManager().getBookmarksIterator(BookmarkType.NOTE);
		while (notes.hasNext()) {
			addresses.add(notes.next().getAddress().getUnsignedOffset());
		}
		return addresses;
	}

	private String openDecompiler(DecompInterface decompiler, Program program) {
		try {
			if (decompiler.openProgram(program)) {
				return null;
			}
			return diagnostic(decompiler.getLastMessage(), "Ghidra could not start the decompiler.");
		} catch (RuntimeException error) {
			return exceptionMessage(error);
		}
	}

	// Each function's decompilation by entry, failed for every function when the decompiler can't
	// start.
	protected Map<Address, Engine.Decompilation> decompile(Program program, Iterator<Function> functions)
			throws Exception {
		if (!functions.hasNext()) {
			return Map.of();
		}
		DecompInterface decompiler = new DecompInterface();
		decompiler.toggleCCode(true);
		String openError = openDecompiler(decompiler, program);
		if (openError == null) {
			return decompileFunctions(program, decompiler, functions);
		}
		decompiler.dispose();
		println("WARNING: " + openError + "; function instructions will still be exported.");
		Map<Address, Engine.Decompilation> failed = new HashMap<>();
		functions.forEachRemaining(
			function -> failed.put(function.getEntryPoint(), failedDecompilation(openError)));
		return failed;
	}

	// Not DecompilerCallback: its pool opens each decompiler under the lock every release waits on.
	private Map<Address, Engine.Decompilation> decompileFunctions(
			Program program, DecompInterface opened, Iterator<Function> functions) throws Exception {
		DecompilerPool<DecompInterface> pool = new DecompilerPool<>(opened, DecompInterface::dispose);
		QCallback<Function, Map.Entry<Address, Engine.Decompilation>> callback = (function, itemMonitor) -> {
			Engine.Decompilation decompilation;
			try {
				decompilation = pool.run(
					() -> openWorkerDecompiler(program),
					decompiler -> collectDecompilation(function, decompiler, itemMonitor));
			} catch (Exception error) {
				if (error instanceof CancelledException || monitor.isCancelled()) {
					throw error;
				}
				decompilation = failedDecompilation(exceptionMessage(error));
			}
			return Map.entry(function.getEntryPoint(), decompilation);
		};

		Map<Address, Engine.Decompilation> decompilations = new ConcurrentHashMap<>();
		try {
			ParallelDecompiler.decompileFunctions(callback, program, functions,
				entry -> decompilations.put(entry.getKey(), entry.getValue()), monitor);
		} finally {
			pool.close();
		}
		monitor.checkCancelled();
		return decompilations;
	}

	protected DecompInterface openWorkerDecompiler(Program program) {
		DecompInterface decompiler = new DecompInterface();
		decompiler.toggleCCode(true);
		String openError = openDecompiler(decompiler, program);
		if (openError != null) {
			decompiler.dispose();
			throw new IllegalStateException(openError);
		}
		return decompiler;
	}

	private Engine.Function collectFunction(
			Function function, AddressSetView body, Listing listing, ReferenceManager references,
			AddressSpace defaultSpace, Map<Long, Integer> namespaces, TemplateSimplifier simplifier,
			Map<Address, String> stringPreviews, Engine.Decompilation decompilation) throws Exception {
		long sizeInAddressUnits = body.getNumAddresses();
		long sizeInBytes = Math.multiplyExact(sizeInAddressUnits, defaultSpace.getAddressableUnitSize());

		Engine.Function.Builder result = Engine.Function.newBuilder()
			.setName(function.getName())
			.setEntry(function.getEntryPoint().getUnsignedOffset())
			.setSize(sizeInBytes)
			.setSignature(signature(function, simplifier));
		Namespace parent = function.getParentNamespace();
		Integer namespace = parent == null ? null : namespaces.get(parent.getID());
		if (namespace != null) {
			result.setNamespace(namespace);
		}
		String plate = plate(listing.getCodeUnitAt(function.getEntryPoint()));
		if (plate != null) {
			result.setPlate(plate);
		}

		// Walk outgoing reference sources across the function body once instead of seeking the
		// reference B-tree on every instruction.
		AddressIterator refSources = references.getReferenceSourceIterator(body, true);
		Address nextRef = refSources.hasNext() ? refSources.next() : null;
		InstructionIterator instructions = listing.getInstructions(body, true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			Instruction instruction = instructions.next();
			Address min = instruction.getMinAddress();
			Address max = instruction.getMaxAddress();
			while (nextRef != null && nextRef.compareTo(min) < 0) {
				nextRef = refSources.hasNext() ? refSources.next() : null;
			}
			List<Address> sources = null;
			while (nextRef != null
					&& nextRef.getAddressSpace().equals(max.getAddressSpace())
					&& nextRef.compareTo(max) <= 0) {
				if (sources == null) {
					sources = new ArrayList<>(2);
				}
				sources.add(nextRef);
				nextRef = refSources.hasNext() ? refSources.next() : null;
			}
			result.addInstructions(collectInstruction(
				instruction, body, listing, references, sources, stringPreviews));
		}
		if (decompilation != null) {
			result.setDecompilation(decompilation);
		}
		return result.build();
	}

	protected Engine.Decompilation collectDecompilation(
			Function function, DecompInterface decompiler, TaskMonitor itemMonitor) throws Exception {
		DecompileResults results = decompiler.decompileFunction(
			function, DECOMPILATION_TIMEOUT_SECONDS, itemMonitor);
		if (results.isCancelled()) {
			if (monitor.isCancelled()) {
				monitor.checkCancelled();
			}
			return failedDecompilation("Ghidra cancelled this function's decompilation.");
		}
		if (results.isTimedOut()) {
			return timedOutDecompilation(diagnostic(
				results.getErrorMessage(), "Decompilation exceeded the "
					+ DECOMPILATION_TIMEOUT_SECONDS + " second time limit."));
		}
		if (!results.decompileCompleted()) {
			return failedDecompilation(diagnostic(
				results.getErrorMessage(), "Ghidra could not decompile this function."));
		}

		DecompiledFunction decompiled = results.getDecompiledFunction();
		if (decompiled == null) {
			return failedDecompilation("Ghidra completed decompilation without returning C code.");
		}

		Engine.Decompilation.Builder result = Engine.Decompilation.newBuilder()
			.setStatus(Engine.Decompilation.Status.SUCCEEDED)
			.setSignature(nullToEmpty(decompiled.getSignature()))
			.setCCode(nullToEmpty(decompiled.getC()));
		ClangTokenGroup markup = results.getCCodeMarkup();
		if (markup != null) {
			for (ClangLine line : DecompilerUtils.toLines(markup)) {
				result.addLines(collectLine(line));
			}
		}
		return result.build();
	}

	private Engine.Line collectLine(ClangLine line) {
		Engine.Line.Builder result = Engine.Line.newBuilder();
		String indent = line.getIndentString();
		if (!indent.isEmpty()) {
			result.addTokens(Engine.Token.newBuilder().setText(indent));
		}
		TreeSet<Long> addresses = new TreeSet<>(Long::compareUnsigned);
		for (ClangToken token : line.getAllTokens()) {
			String text = token.getText();
			if (text != null && !text.isEmpty()) {
				result.addTokens(Engine.Token.newBuilder()
					.setText(text)
					.setKind(tokenKind(token.getSyntaxType())));
			}
			Address address = token.getMinAddress();
			if (address != null) {
				addresses.add(address.getUnsignedOffset());
			}
		}
		return result.addAllAddresses(addresses).build();
	}

	private Engine.Token.Kind tokenKind(int syntaxType) {
		return switch (syntaxType) {
			case ClangToken.KEYWORD_COLOR -> Engine.Token.Kind.KEYWORD;
			case ClangToken.COMMENT_COLOR -> Engine.Token.Kind.COMMENT;
			case ClangToken.TYPE_COLOR -> Engine.Token.Kind.TYPE;
			case ClangToken.FUNCTION_COLOR -> Engine.Token.Kind.FUNCTION;
			case ClangToken.VARIABLE_COLOR -> Engine.Token.Kind.VARIABLE;
			case ClangToken.CONST_COLOR -> Engine.Token.Kind.CONSTANT;
			case ClangToken.PARAMETER_COLOR -> Engine.Token.Kind.PARAMETER;
			case ClangToken.GLOBAL_COLOR -> Engine.Token.Kind.GLOBAL;
			case ClangToken.ERROR_COLOR -> Engine.Token.Kind.ERROR;
			case ClangToken.SPECIAL_COLOR -> Engine.Token.Kind.SPECIAL;
			default -> Engine.Token.Kind.PLAIN;
		};
	}

	protected Engine.Decompilation failedDecompilation(String message) {
		return Engine.Decompilation.newBuilder()
			.setStatus(Engine.Decompilation.Status.FAILED)
			.setErrorMessage(message)
			.build();
	}

	private Engine.Decompilation timedOutDecompilation(String message) {
		return Engine.Decompilation.newBuilder()
			.setStatus(Engine.Decompilation.Status.TIMED_OUT)
			.setErrorMessage(message)
			.build();
	}

	private String diagnostic(String message, String fallback) {
		return message == null || message.isBlank() ? fallback : message;
	}

	protected String exceptionMessage(Exception error) {
		return diagnostic(error.getMessage(), error.getClass().getSimpleName());
	}

	private String nullToEmpty(String value) {
		return value == null ? "" : value;
	}

	private Engine.Instruction collectInstruction(
			Instruction instruction, AddressSetView body, Listing listing,
			ReferenceManager references, List<Address> sources,
			Map<Address, String> stringPreviews) throws Exception {
		StringJoiner operands = new StringJoiner(", ");
		for (int index = 0; index < instruction.getNumOperands(); index++) {
			String operand = instruction.getDefaultOperandRepresentation(index);
			if (operand != null && !operand.isEmpty()) {
				operands.add(operand);
			}
		}

		Engine.Instruction.Builder result = Engine.Instruction.newBuilder()
			.setAddress(instruction.getAddress().getUnsignedOffset())
			.setSize(instruction.getLength())
			.setMnemonic(instruction.getMnemonicString())
			.setOperands(operands.toString())
			.setBytes(ByteString.copyFrom(instruction.getBytes()));
		String comment = instruction.getComment(CommentType.EOL);
		if (comment != null) {
			result.setComment(comment);
		}
		// Ghidra's default EolComments hides automatic comments whenever an EOL comment is set.
		if (comment == null || comment.isEmpty()) {
			if (!body.contains(instruction.getMinAddress(), instruction.getMaxAddress())) {
				result.addAllStrings(strings(instruction));
			} else if (sources != null) {
				result.addAllStrings(stringsForSources(
					instruction, listing, references, sources, stringPreviews));
			}
		}
		return result.build();
	}

	// The lines of Ghidra's automatic end-of-line comment at `instruction` that show a string it
	// refers to, in Ghidra's order. EolComments, built as EolCommentFieldFactory.getField builds it
	// with default options (EolCommentFieldFactory.java 255-256 in Ghidra 12.2), decides which
	// show: none while the instruction has a comment. `previews` only picks the string lines out
	// of the rest, from the references EolComments reads (every address of the instruction,
	// EolComments.java 192-212) written the way it writes them (EolComments.java 318-362).
	protected List<String> strings(Instruction instruction) {
		String comment = instruction.getComment(CommentType.EOL);
		if (comment != null && !comment.isEmpty()) {
			return List.of();
		}
		Listing listing = instruction.getProgram().getListing();
		ReferenceManager references = instruction.getProgram().getReferenceManager();
		Address min = instruction.getMinAddress();
		Address max = instruction.getMaxAddress();
		List<Address> sources = null;
		for (Address from : references.getReferenceSourceIterator(min, true)) {
			if (!from.getAddressSpace().equals(max.getAddressSpace()) || from.compareTo(max) > 0) {
				break;
			}
			if (sources == null) {
				sources = new ArrayList<>(2);
			}
			sources.add(from);
		}
		if (sources == null) {
			return List.of();
		}
		return stringsForSources(instruction, listing, references, sources, null);
	}

	private List<String> stringsForSources(
			Instruction instruction, Listing listing, ReferenceManager references,
			List<Address> sources, Map<Address, String> cache) {
		Set<String> previews = null;
		for (Address from : sources) {
			for (Reference reference : references.getReferencesFrom(from)) {
				if (!reference.isMemoryReference() || reference.getReferenceType().isFlow()) {
					continue;
				}
				String preview = stringPreviewCached(listing, references, reference.getToAddress(), cache);
				if (preview != null) {
					if (previews == null) {
						previews = new HashSet<>();
					}
					previews.add("= " + preview);
				}
			}
		}
		if (previews == null) {
			return List.of();
		}
		List<String> shown = new ArrayList<>(new EolComments(
			instruction, OPERANDS_FOLLOW_POINTERS, EOL_LINES, EOL_EXTRA)
			.getAutomaticComment());
		shown.retainAll(previews);
		return shown;
	}

	private static String stringPreviewCached(
			Listing listing, ReferenceManager references, Address to, Map<Address, String> cache) {
		if (cache == null) {
			return stringPreview(listing, references, to);
		}
		String cached = cache.get(to);
		if (cached != null) {
			return cached == NO_STRING ? null : cached;
		}
		String preview = stringPreview(listing, references, to);
		cache.put(to, preview == null ? NO_STRING : preview);
		return preview;
	}

	private static String stringPreview(Listing listing, ReferenceManager references, Address to) {
		Data data = listing.getDataContaining(to);
		if (data == null) {
			return null;
		}
		if (StringDataInstance.isString(data)) {
			return formatStringData(data, to);
		}
		if (OPERANDS_FOLLOW_POINTERS && data.isPointer()) {
			Reference primary = references.getPrimaryReferenceFrom(data.getMinAddress(), 0);
			if (primary != null && primary.isMemoryReference()) {
				Address target = primary.getToAddress();
				Data pointed = listing.getDataContaining(target);
				if (StringDataInstance.isString(pointed)) {
					return formatStringData(pointed, target);
				}
			}
		}
		return null;
	}

	private static String formatStringData(Data data, Address to) {
		return to.equals(data.getMinAddress())
			? data.getDefaultValueRepresentation()
			: StringDataInstance.getStringDataInstance(data)
				.getByteOffcut((int) to.subtract(data.getMinAddress()))
				.getStringRepresentation();
	}

	// Where Ghidra's CodeBrowser puts the cursor in a program it has no last location for, with
	// default options (ProgramStartingLocationPlugin.getStartingProgramLocation,
	// ProgramStartingLocationPlugin.java 209-292 in Ghidra 12.2): the lowest label or function in
	// the global namespace named after the first starting symbol the program has, each tried bare,
	// then after "_", then after "__"; else the lowest executable address; else the lowest
	// address, where its Listing sits. Null for a program with no memory. The plugin needs a
	// PluginTool, which headless has none of.
	// ponytail: an overlay's address reads as its offset, as function entries do; export the space
	// if a binary starts in one.
	protected Address startAddress(Program program) {
		SymbolTable symbols = program.getSymbolTable();
		for (String name : STARTING_SYMBOLS) {
			for (String prefix : STARTING_PREFIXES) {
				List<Symbol> named = symbols.getLabelOrFunctionSymbols(prefix + name, null);
				if (!named.isEmpty()) {
					return Collections.min(named, Comparator.comparing(Symbol::getAddress)).getAddress();
				}
			}
		}
		AddressSetView executable = program.getMemory().getExecuteSet();
		return executable.isEmpty() ? program.getMinAddress() : executable.getMinAddress();
	}
}
