// Export the analyzed program currently open in Ghidra as a reve.engine.v1.Program.
import ghidra.app.script.GhidraScript;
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
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.Language;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import com.google.protobuf.ByteString;
import generic.concurrent.QCallback;
import reve.engine.v1.Engine;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class Export extends GhidraScript {
	private static final int DECOMPILATION_TIMEOUT_SECONDS = 30;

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
		try (OutputStream output = Files.newOutputStream(outputPath)) {
			exported.writeTo(output);
		}

		println("EXPORT_OK: " + outputPath + " (" + exported.getFunctionsCount() + " functions)");
	}

	private Engine.Program collectProgram(Program program) throws Exception {
		Language language = program.getLanguage();
		AddressSpace defaultSpace = language.getDefaultSpace();
		String format = program.getExecutableFormat();

		Engine.Program.Builder result = Engine.Program.newBuilder()
			.setName(program.getName())
			.setFormat(format == null ? "" : format)
			.setArchitecture(program.getLanguageID().toString())
			.setAddressSizeBits(program.getDefaultPointerSize() * Byte.SIZE);

		Map<Address, Engine.Decompilation> decompilations =
			decompile(program, program.getFunctionManager().getFunctions(true));

		Listing listing = program.getListing();
		FunctionIterator functions = program.getFunctionManager().getFunctions(true);
		while (functions.hasNext()) {
			monitor.checkCancelled();
			Function function = functions.next();
			result.addFunctions(collectFunction(
				function, listing, defaultSpace, decompilations.get(function.getEntryPoint())));
		}
		addNamespacesPlatesAndSignatures(program, result);
		addReferences(program, result);
		return result.addAllBookmarks(bookmarks(program)).build();
	}

	private void addReferences(Program program, Engine.Program.Builder result) throws CancelledException {
		AddressSet code = new AddressSet();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			code.add(function.getBody());
		}
		ReferenceManager manager = program.getReferenceManager();
		List<Reference> found = new ArrayList<>();
		List<AddressSpace> spaces = new ArrayList<>();
		for (Address to : manager.getReferenceDestinationIterator(code, true)) {
			monitor.checkCancelled();
			for (Reference reference : manager.getReferencesTo(to)) {
				Address from = reference.getFromAddress();
				if (reference.isEntryPointReference()) {
					found.add(reference);
				} else if (from.isMemoryAddress()) {
					found.add(reference);
					AddressSpace space = from.getAddressSpace();
					if (space.showSpaceName() && !spaces.contains(space)) {
						spaces.add(space);
					}
				}
			}
		}
		Collections.sort(spaces);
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
						.setSpace(spaces.indexOf(space))
						.setAddress(from.getUnsignedOffset()));
				} else {
					message.setAddress(from.getUnsignedOffset());
				}
			}
			result.addReferences(message);
		}
		for (Function function : program.getFunctionManager().getFunctions(true)) {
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

	private Map<Long, Integer> addNamespaces(Program program, Engine.Program.Builder result) {
		Map<Long, Integer> index = new HashMap<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			ArrayDeque<Namespace> unseen = new ArrayDeque<>();
			for (Namespace namespace = function.getParentNamespace();
					!namespace.isGlobal() && !index.containsKey(namespace.getID());
					namespace = namespace.getParentNamespace()) {
				unseen.push(namespace);
			}
			for (Namespace namespace : unseen) {
				Engine.Namespace.Builder entry = Engine.Namespace.newBuilder().setName(namespace.getName());
				Integer parent = index.get(namespace.getParentNamespace().getID());
				if (parent != null) {
					entry.setParent(parent);
				}
				index.put(namespace.getID(), result.getNamespacesCount());
				result.addNamespaces(entry);
			}
		}
		return index;
	}

	private void addNamespacesPlatesAndSignatures(Program program, Engine.Program.Builder result)
			throws CancelledException {
		Map<Long, Integer> namespaces = addNamespaces(program, result);
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		FunctionManager manager = program.getFunctionManager();
		Listing listing = program.getListing();
		TemplateSimplifier simplifier = new TemplateSimplifier();
		for (Engine.Function.Builder exported : result.getFunctionsBuilderList()) {
			monitor.checkCancelled();
			Function function = manager.getFunctionAt(space.getAddress(exported.getEntry()));
			if (function == null) {
				continue;
			}
			Integer namespace = namespaces.get(function.getParentNamespace().getID());
			if (namespace != null) {
				exported.setNamespace(namespace);
			}
			String plate = plate(listing.getCodeUnitAt(function.getEntryPoint()));
			if (plate != null) {
				exported.setPlate(plate);
			}
			exported.setSignature(signature(function, simplifier));
		}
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
		if (callingConvention.equals(Function.DEFAULT_CALLING_CONVENTION_STRING)) {
			callingConvention = function.getCallingConvention().getName();
		}
		if (!callingConvention.equals(Function.UNKNOWN_CALLING_CONVENTION_STRING)) {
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

	private DecompInterface openWorkerDecompiler(Program program) {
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
			Function function, Listing listing, AddressSpace defaultSpace,
			Engine.Decompilation decompilation) throws Exception {
		AddressSetView body = function.getBody();
		long sizeInAddressUnits = body.getNumAddresses();
		long sizeInBytes = Math.multiplyExact(sizeInAddressUnits, defaultSpace.getAddressableUnitSize());

		Engine.Function.Builder result = Engine.Function.newBuilder()
			.setName(function.getName())
			.setEntry(function.getEntryPoint().getUnsignedOffset())
			.setSize(sizeInBytes);

		InstructionIterator instructions = listing.getInstructions(body, true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			result.addInstructions(collectInstruction(instructions.next()));
		}
		result.setDecompilation(decompilation);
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

	private Engine.Decompilation failedDecompilation(String message) {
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

	private Engine.Instruction collectInstruction(Instruction instruction) throws Exception {
		StringBuilder operands = new StringBuilder();
		for (int index = 0; index < instruction.getNumOperands(); index++) {
			if (index > 0) {
				operands.append(", ");
			}
			operands.append(instruction.getDefaultOperandRepresentation(index));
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
		return result.build();
	}
}
