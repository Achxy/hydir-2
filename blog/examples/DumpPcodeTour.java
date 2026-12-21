// Dumps raw and high P-code for every tour_* function of pcode-tour.elf.
// Headless post-script; the single argument is the output text file.
//@category HydIR

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.processors.sleigh.template.OpTpl;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.pcode.PcodeFormatter;
import ghidra.app.util.pcode.StringPcodeFormatter;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

public class DumpPcodeTour extends GhidraScript {

	private static final String PREFIX = "tour_";
	private static final String[] STYLES = { "firstpass", "normalize", "decompile" };
	private static final String[] HIGH_STYLES = { "decompile", "normalize" };
	private static final List<String> HIGH_FUNCTIONS =
		List.of("tour_sum_weights", "tour_pick", "tour_bump", "tour_switch");

	private static final String[] BUILD_COMMANDS = {
		"clang --target=x86_64-unknown-linux-gnu -c pcode-tour.s -o $TMP/tour-asm.o",
		"clang --target=x86_64-unknown-linux-gnu -O1 -g -ffreestanding -fno-pic " +
			"-fno-stack-protector -fno-asynchronous-unwind-tables " +
			"-fdebug-compilation-dir=. -c pcode-tour.c -o $TMP/tour-c.o",
		"ld.lld -static -nostdlib --build-id=none --image-base=0x400000 -e tour_entry " +
			"-o pcode-tour.elf $TMP/tour-asm.o $TMP/tour-c.o",
	};
	private static final String HEADLESS_COMMAND =
		"analyzeHeadless <project dir> PcodeTour -import <examples dir>/pcode-tour.elf " +
			"-scriptPath <examples dir> -postScript DumpPcodeTour.java " +
			"<examples dir>/pcode-tour.txt -deleteProject";

	private final StringBuilder out = new StringBuilder();

	private void line(String text) {
		out.append(text).append('\n');
	}

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: DumpPcodeTour.java <output file>");
		}

		List<Function> functions = new ArrayList<>();
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			if (function.getName().startsWith(PREFIX)) {
				functions.add(function);
			}
		}

		// style -> function name -> decompiler results
		Map<String, Map<String, DecompileResults>> high = new LinkedHashMap<>();
		List<DecompInterface> interfaces = new ArrayList<>();
		try {
			for (String style : STYLES) {
				DecompInterface decompiler = new DecompInterface();
				interfaces.add(decompiler);
				DecompileOptions options = new DecompileOptions();
				options.grabFromProgram(currentProgram);
				decompiler.setOptions(options);
				decompiler.toggleSyntaxTree(true);
				decompiler.toggleCCode(true);
				decompiler.setSimplificationStyle(style);
				if (!decompiler.openProgram(currentProgram)) {
					throw new IllegalStateException(
						"decompiler failed to open program: " + decompiler.getLastMessage());
				}
				Map<String, DecompileResults> byFunction = new LinkedHashMap<>();
				for (Function function : functions) {
					byFunction.put(function.getName(),
						decompiler.decompileFunction(function, 120, monitor));
				}
				high.put(style, byFunction);
			}

			writeHeader();
			writeSpaces();
			Map<String, int[]> rawCounts = new LinkedHashMap<>();
			for (Function function : functions) {
				rawCounts.put(function.getName(), writeRaw(function));
			}
			for (String name : HIGH_FUNCTIONS) {
				for (String style : HIGH_STYLES) {
					writeHigh(name, style, high.get(style).get(name));
				}
			}
			writeCounts(functions, rawCounts, high);
		}
		finally {
			for (DecompInterface decompiler : interfaces) {
				decompiler.dispose();
			}
		}

		Files.write(Path.of(args[0]), out.toString().getBytes(StandardCharsets.UTF_8));
		println("DumpPcodeTour: wrote " + out.length() + " characters");
	}

	private void writeHeader() {
		line("# Ghidra P-code tour dump. Written by DumpPcodeTour.java; do not edit by hand.");
		line("# Ghidra version: " + Application.getApplicationVersion() + " " +
			Application.getApplicationReleaseName() + ", build date " +
			Application.getBuildDate());
		line("# Language ID: " + currentProgram.getLanguageID());
		line("# Compiler spec ID: " + currentProgram.getCompilerSpec().getCompilerSpecID());
		line("# ELF file: " + currentProgram.getName());
		line("# ELF SHA-256: " + currentProgram.getExecutableSHA256());
		line("# Build commands (clang and ld.lld from LLVM 22.1.0, run in the examples directory):");
		for (String command : BUILD_COMMANDS) {
			line("#   " + command);
		}
		line("# Headless command (default auto-analysis):");
		line("#   " + HEADLESS_COMMAND);
		line("#");
		line("# RAW sections: per instruction, each op from Instruction.getPcode() is two lines:");
		line("#   #<n>  text from ghidra.app.util.pcode.StringPcodeFormatter (the Listing form;");
		line("#         <k> on its own line is a p-code label inside the instruction)");
		line("#         PcodeOp.toString(), the (space, offset, size) form");
		line("# HIGH sections: <instruction address>:<sequence time>  PcodeOpAST.toString()");
		line("#   ; HighVariable.getName() of the output and inputs. UNNAMED is the name Ghidra");
		line("#   gives a HighVariable that has no symbol.");
		line("# SPACES: endian is Language.isBigEndian(); AddressSpace has no per-space accessor.");
		line("# COUNTS: high columns are HighFunction.getPcodeOps() totals per simplification style.");
		line("");
	}

	private void writeSpaces() {
		Language language = currentProgram.getLanguage();
		String endian = language.isBigEndian() ? "big" : "little";
		line("== SPACES");
		line(String.format("%-10s %-7s %-10s %-10s %-9s %s", "name", "id", "type", "addr_bytes",
			"unit_size", "endian"));
		for (AddressSpace space : language.getAddressFactory().getAllAddressSpaces()) {
			line(String.format("%-10s %-7s %-10s %-10d %-9d %s", space.getName(),
				"0x" + Integer.toHexString(space.getSpaceID()), spaceTypeName(space),
				(space.getSize() + 7) / 8, space.getAddressableUnitSize(), endian));
		}
		line("");
	}

	private static String spaceTypeName(AddressSpace space) {
		switch (space.getType()) {
			case AddressSpace.TYPE_CONSTANT:
				return "constant";
			case AddressSpace.TYPE_RAM:
				return "ram";
			case AddressSpace.TYPE_CODE:
				return "code";
			case AddressSpace.TYPE_UNIQUE:
				return "unique";
			case AddressSpace.TYPE_REGISTER:
				return "register";
			case AddressSpace.TYPE_STACK:
				return "stack";
			case AddressSpace.TYPE_JOIN:
				return "join";
			case AddressSpace.TYPE_OTHER:
				return "other";
			case AddressSpace.TYPE_SYMBOL:
				return "symbol";
			case AddressSpace.TYPE_EXTERNAL:
				return "external";
			case AddressSpace.TYPE_VARIABLE:
				return "variable";
			default:
				return "type" + space.getType();
		}
	}

	/** @return { instruction count, raw p-code op count } */
	private int[] writeRaw(Function function) throws Exception {
		Language language = currentProgram.getLanguage();
		AddressFactory addressFactory = currentProgram.getAddressFactory();
		StringPcodeFormatter formatter = new StringPcodeFormatter();

		List<Instruction> instructions = new ArrayList<>();
		int opCount = 0;
		for (Instruction instruction : currentProgram.getListing()
				.getInstructions(function.getBody(), true)) {
			instructions.add(instruction);
			opCount += instruction.getPcode().length;
		}

		line("== RAW " + function.getName() + " @ " + function.getEntryPoint() + " (" +
			instructions.size() + " instructions, " + opCount + " raw p-code ops)");
		for (Instruction instruction : instructions) {
			StringBuilder bytes = new StringBuilder();
			for (byte b : instruction.getBytes()) {
				if (bytes.length() != 0) {
					bytes.append(' ');
				}
				bytes.append(String.format("%02x", b & 0xff));
			}
			line(instruction.getAddress() + ": " + bytes + "  " + instruction.toString());
			if (instruction.getFlowType().isComputed()) {
				List<String> flows = new ArrayList<>();
				for (Address flow : instruction.getFlows()) {
					flows.add(flow.toString());
				}
				line("    flows: " + (flows.isEmpty() ? "(none)" : String.join(", ", flows)));
			}

			PcodeOp[] ops = instruction.getPcode();
			if (ops.length == 0) {
				continue;
			}
			List<PcodeOp> opList = Arrays.asList(ops);
			// One formatter call per instruction so that p-code-relative branches get their
			// labels. The formatter emits exactly one line per template; label templates are
			// the extra entries, so the remaining lines pair with the ops in order.
			List<OpTpl> templates = PcodeFormatter.getPcodeOpTemplates(addressFactory, opList);
			String[] formatted = formatter.formatOps(language, addressFactory, opList).split("\\R");
			if (formatted.length != templates.size()) {
				throw new IllegalStateException("formatter produced " + formatted.length +
					" lines for " + templates.size() + " templates at " +
					instruction.getAddress());
			}
			int next = 0;
			for (int i = 0; i < formatted.length; i++) {
				if (templates.get(i).getOpcode() == PcodeOp.PTRADD) {
					line("  " + formatted[i].strip());
					continue;
				}
				PcodeOp op = ops[next++];
				line(String.format("  #%-2d  %s", op.getSeqnum().getTime(), formatted[i].strip()));
				line("       " + op.toString());
			}
			if (next != ops.length) {
				throw new IllegalStateException(
					"formatter lines do not pair with ops at " + instruction.getAddress());
			}
		}
		line("");
		return new int[] { instructions.size(), opCount };
	}

	private static HighFunction highFunction(DecompileResults results) {
		if (results == null || !results.decompileCompleted()) {
			return null;
		}
		return results.getHighFunction();
	}

	private static int countOps(HighFunction highFunction) {
		int count = 0;
		for (Iterator<PcodeOpAST> it = highFunction.getPcodeOps(); it.hasNext(); it.next()) {
			count++;
		}
		return count;
	}

	private void writeHigh(String name, String style, DecompileResults results) {
		HighFunction highFunction = highFunction(results);
		if (highFunction == null) {
			line("== HIGH " + name + " style=" + style + " (failed: " +
				(results == null ? "no such function" : results.getErrorMessage().strip()) + ")");
			line("");
			return;
		}
		List<PcodeBlockBasic> blocks = highFunction.getBasicBlocks();
		line("== HIGH " + name + " style=" + style + " (" + countOps(highFunction) + " ops, " +
			blocks.size() + " basic blocks)");
		if (style.equals("decompile")) {
			line("-- C");
			String c = results.getDecompiledFunction().getC();
			for (String cLine : c.strip().split("\\R")) {
				line(cLine.stripTrailing());
			}
		}
		line("-- ops");
		for (PcodeBlockBasic block : blocks) {
			List<String> in = new ArrayList<>();
			for (int i = 0; i < block.getInSize(); i++) {
				in.add(Integer.toString(block.getIn(i).getIndex()));
			}
			List<String> outEdges = new ArrayList<>();
			for (int i = 0; i < block.getOutSize(); i++) {
				outEdges.add(Integer.toString(block.getOut(i).getIndex()));
			}
			line("block " + block.getIndex() + " [" + block.getStart() + "-" + block.getStop() +
				"] in=[" + String.join(",", in) + "] out=[" + String.join(",", outEdges) + "]");
			for (Iterator<PcodeOp> it = block.getIterator(); it.hasNext();) {
				PcodeOp op = it.next();
				StringBuilder text = new StringBuilder();
				text.append("  ")
						.append(op.getSeqnum().getTarget())
						.append(':')
						.append(op.getSeqnum().getTime())
						.append("  ")
						.append(op.toString());
				List<String> names = new ArrayList<>();
				addName(names, "out", op.getOutput());
				for (int i = 0; i < op.getNumInputs(); i++) {
					addName(names, "in" + i, op.getInput(i));
				}
				if (!names.isEmpty()) {
					text.append(" ; ").append(String.join(" ", names));
				}
				line(text.toString());
			}
		}
		line("");
	}

	private static void addName(List<String> names, String role, Varnode varnode) {
		if (varnode == null) {
			return;
		}
		HighVariable variable = varnode.getHigh();
		if (variable == null) {
			return;
		}
		String name = variable.getName();
		if (name != null && !name.isEmpty()) {
			names.add(role + "=" + name);
		}
	}

	private void writeCounts(List<Function> functions, Map<String, int[]> rawCounts,
			Map<String, Map<String, DecompileResults>> high) {
		line("== COUNTS");
		String format = "%-18s %12s %8s %10s %10s %10s";
		line(String.format(format, "function", "instructions", "raw_ops", (Object) STYLES[0],
			STYLES[1], STYLES[2]));
		int instructionTotal = 0;
		int rawTotal = 0;
		for (Function function : functions) {
			String name = function.getName();
			int[] raw = rawCounts.get(name);
			instructionTotal += raw[0];
			rawTotal += raw[1];
			String[] highCounts = new String[STYLES.length];
			for (int i = 0; i < STYLES.length; i++) {
				HighFunction highFunction = highFunction(high.get(STYLES[i]).get(name));
				highCounts[i] = highFunction == null ? "-" : Integer.toString(countOps(highFunction));
			}
			line(String.format(format, name, raw[0], raw[1], highCounts[0], highCounts[1],
				highCounts[2]));
		}
		line(String.format(format, "total", instructionTotal, rawTotal, "", "", "").stripTrailing());
	}
}
