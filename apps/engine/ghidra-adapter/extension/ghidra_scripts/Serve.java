// Keep the program open: send it without its decompilations, then each function's decompilation
// as it finishes, the functions rêve is looking at first, and make rêve's edits to it, one at a
// time, over the connection rêve listens on. Usage: Serve.java <port> <export|edit>, with the
// token rêve expects first in REVE_SESSION_TOKEN, since other users can read a process's
// arguments but not its environment.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import generic.concurrent.QCallback;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import reve.engine.v1.Engine;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class Serve extends Export {
	private final Stream stream = new Stream();
	private final DecompilerPool<WarmDecompiler> pool =
		new DecompilerPool<>(warm -> warm.decompiler.dispose());
	private final List<Thread> workers = new ArrayList<>();
	private final List<TaskMonitor> workerMonitors = new ArrayList<>();
	private final AtomicInteger working = new AtomicInteger();
	private final AtomicLong editEpoch = new AtomicLong();
	private Socket socket;
	private OutputStream out;
	private boolean closed;
	private boolean streaming;

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String token = System.getenv("REVE_SESSION_TOKEN");
		if (args.length != 2 || !List.of("export", "edit").contains(args[1]) || token == null) {
			throw new IllegalArgumentException(
				"Usage: REVE_SESSION_TOKEN=<token> Serve.java <port> <export|edit>");
		}
		// Headless runs a script in one transaction, which keeps the program from saving until the
		// script ends. Each edit takes its own transaction and saves instead.
		end(true);
		try (Socket connection = new Socket(InetAddress.getLoopbackAddress(), Integer.parseInt(args[0]))) {
			connection.setTcpNoDelay(true);
			socket = connection;
			InputStream in = new BufferedInputStream(connection.getInputStream());
			out = new BufferedOutputStream(connection.getOutputStream());
			out.write((token + "\n").getBytes(StandardCharsets.UTF_8));
			out.flush();
			try {
				if (args[1].equals("export")) {
					streaming = entriesAscend();
					Engine.Program program = collectProgram(currentProgram);
					sendOnceSaved(program, out);
					if (streaming) {
						startWorkers();
					}
				}
				// rêve closing the connection ends the script, and Ghidra exits.
				for (Engine.ToGhidra message; (message = Engine.ToGhidra.parseDelimitedFrom(in)) != null; ) {
					switch (message.getKindCase()) {
						case EDIT -> answer(message.getEdit());
						case FOCUS -> stream.focus(message.getFocus().getEntriesList());
						default -> throw new IllegalStateException(
							"This rêve extension can't read a " + message.getKindCase() + " message.");
					}
				}
			} finally {
				close();
			}
		} finally {
			// Headless would save an import a second time, as "<name>.0", since the name is taken.
			currentProgram.setTemporary(true);
			start();
		}
	}

	// A program just imported is saved only after the script ends.
	private void sendOnceSaved(Engine.Program program, OutputStream out) throws Exception {
		if (!currentProgram.getDomainFile().isInWritableProject()) {
			getState().getProject().getProjectData().getRootFolder()
				.createFile(currentProgram.getName(), currentProgram, monitor);
		}
		program.writeDelimitedTo(out);
		out.flush();
	}

	// rêve finds a streamed decompilation's function by its entry's offset alone, which an overlay
	// can repeat. Such a program comes whole, as from Export.java.
	private boolean entriesAscend() {
		Long previous = null;
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			long entry = function.getEntryPoint().getUnsignedOffset();
			if (previous != null && Long.compareUnsigned(entry, previous) <= 0) {
				return false;
			}
			previous = entry;
		}
		return true;
	}

	@Override
	protected Map<Address, Engine.Decompilation> decompile(Program program, Iterator<Function> functions)
			throws Exception {
		if (!streaming) {
			return super.decompile(program, functions);
		}
		return Map.of();
	}

	private Map<Address, Engine.Decompilation> decompileNow(Set<Function> functions) throws Exception {
		if (functions.isEmpty()) {
			return Map.of();
		}
		if (functions.size() == 1) {
			Function function = functions.iterator().next();
			return Map.of(function.getEntryPoint(), decompileInPool(function, monitor));
		}
		QCallback<Function, Map.Entry<Address, Engine.Decompilation>> callback = (function, itemMonitor) ->
			Map.entry(function.getEntryPoint(), decompileInPool(function, itemMonitor));
		Map<Address, Engine.Decompilation> decompilations = new ConcurrentHashMap<>();
		ParallelDecompiler.decompileFunctions(callback, currentProgram, functions.iterator(),
			entry -> decompilations.put(entry.getKey(), entry.getValue()), monitor);
		monitor.checkCancelled();
		return decompilations;
	}

	private WarmDecompiler openWarmDecompiler() {
		long epoch = editEpoch.get();
		return new WarmDecompiler(openWorkerDecompiler(currentProgram), epoch);
	}

	private Engine.Decompilation decompileInPool(Function function, TaskMonitor itemMonitor)
			throws Exception {
		try {
			return pool.run(this::openWarmDecompiler, warm -> {
				warm.sync(editEpoch.get());
				return collectDecompilation(function, warm.decompiler, itemMonitor);
			});
		} catch (Exception error) {
			if (error instanceof CancelledException || monitor.isCancelled() || itemMonitor.isCancelled()) {
				throw error;
			}
			return failedDecompilation(exceptionMessage(error));
		}
	}

	private void startWorkers() {
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			stream.add(function);
		}
		int count = Math.max(1, Math.min(SystemUtilities.getDefaultThreadPoolSize(), stream.size()));
		working.set(count);
		for (int worker = 0; worker < count; worker++) {
			TaskMonitor workerMonitor = new TaskMonitorAdapter(true);
			workerMonitors.add(workerMonitor);
			workers.add(new Thread(() -> work(workerMonitor), "rêve decompiler " + worker));
		}
		workers.forEach(Thread::start);
	}

	private void work(TaskMonitor workerMonitor) {
		try {
			for (Function function; (function = stream.next()) != null; ) {
				Engine.Decompilation decompilation = decompileInPool(function, workerMonitor);
				send(Engine.FromGhidra.newBuilder()
					.setDecompiled(Engine.Decompiled.newBuilder()
						.setEntry(function.getEntryPoint().getUnsignedOffset())
						.setDecompilation(decompilation))
					.build());
			}
			if (working.decrementAndGet() == 0) {
				for (Thread worker : workers) {
					if (worker != Thread.currentThread()) {
						worker.join();
					}
				}
				send(Engine.FromGhidra.newBuilder().setDone(Engine.Done.getDefaultInstance()).build());
			}
		} catch (Throwable error) {
			if (stopSending()) {
				Msg.error(this, "rêve stopped decompiling", error);
			}
			hangUp();
		}
	}

	private synchronized void send(Engine.FromGhidra message) throws IOException {
		if (closed) {
			return;
		}
		message.writeDelimitedTo(out);
		out.flush();
	}

	private synchronized boolean stopSending() {
		boolean sending = !closed;
		closed = true;
		return sending;
	}

	private void hangUp() {
		stopSending();
		try {
			socket.close();
		} catch (IOException error) {
		}
	}

	// Ends the stream before the script returns and Ghidra closes the program: nothing more is
	// sent, then every worker is cancelled and waited for. Interrupts don't end the wait, as in
	// DecompilerPool.
	private void close() {
		stopSending();
		stream.close();
		workerMonitors.forEach(TaskMonitor::cancel);
		boolean interrupted = false;
		for (Thread worker : workers) {
			while (worker.isAlive()) {
				try {
					worker.join();
				} catch (InterruptedException error) {
					interrupted = true;
				}
			}
		}
		if (interrupted) {
			Thread.currentThread().interrupt();
		}
		pool.close();
	}

	private void answer(Engine.Edit edit) throws Exception {
		stream.pause();
		try {
			send(Engine.FromGhidra.newBuilder().setChanges(apply(edit)).build());
		} finally {
			stream.resume();
		}
	}

	// Makes `edit` and saves the program, then decompiles again the functions whose C it changed.
	// An edit Ghidra refuses changes nothing and says why.
	private Engine.Changes apply(Engine.Edit edit) throws Exception {
		Engine.Changes.Builder changes = Engine.Changes.newBuilder();
		Set<Function> named = Set.of();
		int transaction = currentProgram.startTransaction("rêve " + edit.getKindCase());
		boolean commit = false;
		try {
			switch (edit.getKindCase()) {
				case RENAME -> named = rename(edit.getRename());
				case COMMENT -> changes.addComments(comment(edit.getComment()));
				case BOOKMARK -> changes.addBookmarks(bookmark(edit.getBookmark()));
				default -> throw new InvalidInputException("This rêve extension can't make that edit.");
			}
			commit = true;
		} catch (Exception error) {
			return Engine.Changes.newBuilder().setError(exceptionMessage(error)).build();
		} finally {
			currentProgram.endTransaction(transaction, commit);
		}
		currentProgram.save("rêve " + edit.getKindCase(), monitor);
		for (Engine.Comment comment : changes.getCommentsList()) {
			Instruction instruction = getInstructionAt(toAddr(comment.getAddress()));
			if (instruction != null) {
				changes.addStrings(Engine.Strings.newBuilder()
					.setAddress(comment.getAddress())
					.addAllLines(strings(instruction)));
			}
		}
		editEpoch.incrementAndGet();

		stream.retire(named);
		Map<Address, Engine.Decompilation> decompiled = decompileNow(named);
		for (Function function : named) {
			changes.addFunctions(Engine.Function.newBuilder()
				.setName(function.getName())
				.setEntry(function.getEntryPoint().getUnsignedOffset())
				.setDecompilation(decompiled.get(function.getEntryPoint())));
		}
		if (edit.hasRename()) {
			Address start = startAddress(currentProgram);
			if (start != null) {
				changes.setStart(start.getUnsignedOffset());
			}
			changes.setImports(Engine.Imports.newBuilder().addAllLibraries(libraries(currentProgram)));
		}
		return changes.build();
	}

	// Names the function, or gives it Ghidra's default name back when the name is empty. Returns the
	// functions whose C shows the name: the function, its thunks, those referring to either, and
	// those reading a pointer to either, which Ghidra labels with the name.
	private Set<Function> rename(Engine.Rename rename) throws Exception {
		Function function = getFunctionAt(toAddr(rename.getEntry()));
		if (function == null) {
			throw new InvalidInputException("No function starts at " + toAddr(rename.getEntry()) + ".");
		}
		if (rename.getName().isEmpty()) {
			function.setName(null, SourceType.DEFAULT);
		} else {
			function.setName(rename.getName(), SourceType.USER_DEFINED);
		}

		Set<Function> named = new LinkedHashSet<>();
		named.add(function);
		Address[] thunks = function.getFunctionThunkAddresses(true);
		if (thunks != null) {
			for (Address thunk : thunks) {
				Function thunkFunction = getFunctionAt(thunk);
				if (thunkFunction != null) {
					named.add(thunkFunction);
				}
			}
		}
		ReferenceManager references = currentProgram.getReferenceManager();
		for (Function target : List.copyOf(named)) {
			for (Reference reference : references.getReferencesTo(target.getEntryPoint())) {
				Function referrer = getFunctionContaining(reference.getFromAddress());
				if (referrer != null) {
					named.add(referrer);
					continue;
				}
				for (Reference read : references.getReferencesTo(reference.getFromAddress())) {
					Function reader = getFunctionContaining(read.getFromAddress());
					if (reader != null) {
						named.add(reader);
					}
				}
			}
		}
		return named;
	}

	// Sets the instruction's end-of-line comment, or removes it when the text is empty.
	private Engine.Comment comment(Engine.Comment comment) throws InvalidInputException {
		Address address = toAddr(comment.getAddress());
		Instruction instruction = getInstructionAt(address);
		if (instruction == null) {
			throw new InvalidInputException("No instruction at " + address + ".");
		}
		instruction.setComment(CommentType.EOL, comment.getText().isEmpty() ? null : comment.getText());
		String now = instruction.getComment(CommentType.EOL);
		return comment.toBuilder().setText(now == null ? "" : now).build();
	}

	// Adds a Note bookmark at the address, or removes every Note bookmark there.
	private Engine.Bookmark bookmark(Engine.Bookmark bookmark) {
		Address address = toAddr(bookmark.getAddress());
		BookmarkManager bookmarks = currentProgram.getBookmarkManager();
		Bookmark[] notes = bookmarks.getBookmarks(address, BookmarkType.NOTE);
		if (bookmark.getOn() && notes.length == 0) {
			bookmarks.setBookmark(address, BookmarkType.NOTE, "", "");
		} else if (!bookmark.getOn()) {
			for (Bookmark note : notes) {
				bookmarks.removeBookmark(note);
			}
		}
		return bookmark;
	}

	private static final class WarmDecompiler {
		final DecompInterface decompiler;
		long seenEpoch;

		WarmDecompiler(DecompInterface decompiler, long seenEpoch) {
			this.decompiler = decompiler;
			this.seenEpoch = seenEpoch;
		}

		void sync(long epoch) {
			if (seenEpoch != epoch) {
				decompiler.flushCache();
				seenEpoch = epoch;
			}
		}
	}

	private static final class Stream {
		private final TreeMap<Long, Function> left = new TreeMap<>(Long::compareUnsigned);
		private List<Long> focus = List.of();
		private boolean paused;

		synchronized void add(Function function) {
			left.put(function.getEntryPoint().getUnsignedOffset(), function);
		}

		synchronized int size() {
			return left.size();
		}

		synchronized Function next() throws InterruptedException {
			while (paused) {
				wait();
			}
			for (Long entry : focus) {
				Function function = left.remove(entry);
				if (function != null) {
					return function;
				}
			}
			Map.Entry<Long, Function> lowest = left.pollFirstEntry();
			return lowest == null ? null : lowest.getValue();
		}

		synchronized void focus(List<Long> entries) {
			focus = entries;
		}

		synchronized void pause() {
			paused = true;
		}

		synchronized void resume() {
			paused = false;
			notifyAll();
		}

		synchronized void retire(Collection<Function> functions) {
			for (Function function : functions) {
				left.remove(function.getEntryPoint().getUnsignedOffset());
			}
		}

		synchronized void close() {
			left.clear();
			resume();
		}
	}
}
