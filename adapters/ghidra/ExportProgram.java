// Ghidra 12.2 script: export function addresses, call references, and C pseudocode.
// Arguments: output JSON path, maximum function count.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.data.AbstractSignedIntegerDataType;
import ghidra.program.model.data.AbstractUnsignedIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.UnsignedInteger16DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ExportProgram extends ghidra.app.script.GhidraScript {
    private static final int PARALLEL_DECOMPILE_THRESHOLD = 1500;

    private static final class ExportRow {
        final String entry;
        final String rowJson;
        final String cCode;
        ExportRow(String entry, String rowJson, String cCode) {
            this.entry = entry;
            this.rowJson = rowJson;
            this.cCode = cCode;
        }
    }

    private ExportRow buildExportRow(Function function, String entry, String relative,
                                     List<String> calls, DecompileResults result) {
        String pseudocode = "";
        String status = "unavailable";
        List<String> parameters = new ArrayList<>();
        String cCodeOut = null;
        if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
            String cCode = result.getDecompiledFunction().getC();
            if (cCode != null && !cCode.isEmpty()) {
                pseudocode = cCode;
                status = "decompiled";
                cCodeOut = cCode;
            }
            HighFunction highFunction = result.getHighFunction();
            if (highFunction != null) {
                FunctionPrototype prototype = highFunction.getFunctionPrototype();
                for (int i = 0; i < prototype.getNumParams(); i++) {
                    HighSymbol parameter = prototype.getParam(i);
                    if (parameter == null || parameter.getDataType() == null) continue;
                    DataType dataType = parameter.getDataType();
                    String kind = dataType instanceof AbstractSignedIntegerDataType ? "signedInteger"
                        : dataType instanceof AbstractUnsignedIntegerDataType ? "unsignedInteger" : "other";
                    StringBuilder encoded = new StringBuilder("{");
                    encoded.append("\"name\":").append(quote(parameter.getName())).append(',');
                    encoded.append("\"dataType\":").append(quote(dataType.getName())).append(',');
                    encoded.append("\"bitWidth\":").append(dataType.getLength() * 8).append(',');
                    encoded.append("\"kind\":").append(quote(kind)).append('}');
                    parameters.add(encoded.toString());
                }
            }
        }
        StringBuilder row = new StringBuilder("{");
        row.append("\"name\":").append(quote(function.getName())).append(',');
        row.append("\"entryAddress\":").append(quote(entry)).append(',');
        row.append("\"imageRelativeOffset\":").append(quote(relative)).append(',');
        row.append("\"signature\":").append(quote(function.getPrototypeString(false, false))).append(',');
        row.append("\"bodyBytes\":").append(function.getBody().getNumAddresses()).append(',');
        row.append("\"thunk\":").append(function.isThunk()).append(',');
        row.append("\"decompilationStatus\":").append(quote(status)).append(',');
        row.append("\"calledAddresses\":[");
        for (int i = 0; i < calls.size(); i++) { if (i > 0) row.append(','); row.append(quote(calls.get(i))); }
        row.append("],\"pseudocode\":").append(quote(pseudocode)).append(',');
        row.append("\"parameters\":[");
        for (int i = 0; i < parameters.size(); i++) { if (i > 0) row.append(','); row.append(parameters.get(i)); }
        row.append("]}");
        return new ExportRow(entry, row.toString(), cCodeOut);
    }
    private String quote(String value) {
        if (value == null) return "\"\"";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default: if (c < 0x20) out.append(String.format("\\u%04x", (int)c)); else out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private boolean isX1OrW1(Object obj) {
        if (!(obj instanceof Register)) return false;
        String rname = ((Register) obj).getName();
        return "x1".equals(rname) || "w1".equals(rname);
    }

    private boolean callerReadsX1AfterCall(Function callee) {
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(callee.getEntryPoint());
        while (refs.hasNext() && !monitor.isCancelled()) {
            Reference ref = refs.next();
            if (!ref.getReferenceType().isCall()) continue;
            Instruction callInst = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            if (callInst == null) continue;
            Instruction cur = callInst.getNext();
            int steps = 0;
            while (cur != null && steps < 8) {
                Object[] inputs = cur.getInputObjects();
                if (inputs != null) {
                    for (Object obj : inputs) {
                        if (isX1OrW1(obj)) {
                            return true;
                        }
                    }
                }
                if (cur.getFlowType().isCall() || cur.getFlowType().isJump() || cur.getFlowType().isTerminal()) {
                    break;
                }
                boolean overwritten = false;
                Object[] results = cur.getResultObjects();
                if (results != null) {
                    for (Object obj : results) {
                        if (isX1OrW1(obj)) {
                            overwritten = true;
                            break;
                        }
                    }
                }
                if (overwritten) break;
                cur = cur.getNext();
                steps++;
            }
        }
        return false;
    }

    private boolean returnsArm64PairInX0X1(Function function) {
        if (function == null || function.isExternal() || function.isThunk()) return false;
        String lang = currentProgram.getLanguageID().toString();
        if (!lang.startsWith("AARCH64")) return false;
        if (!callerReadsX1AfterCall(function)) return false;
        InstructionIterator it = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction inst = it.next();
            if (!inst.getFlowType().isTerminal()) continue;
            String mnem = inst.getMnemonicString();
            if (mnem == null || !mnem.toLowerCase().startsWith("ret")) continue;
            Instruction cur = inst.getPrevious();
            int steps = 0;
            boolean x1ConsumedBeforeRet = false;
            while (cur != null && steps < 6 && function.getBody().contains(cur.getAddress())) {
                if (cur.getFlowType().isCall() || cur.getFlowType().isJump() || cur.getFlowType().isTerminal()) {
                    break;
                }
                Object[] results = cur.getResultObjects();
                if (results != null) {
                    for (Object obj : results) {
                        if (isX1OrW1(obj)) {
                            if (!x1ConsumedBeforeRet) {
                                return true;
                            }
                            break;
                        }
                    }
                }
                Object[] inputs = cur.getInputObjects();
                if (inputs != null) {
                    for (Object obj : inputs) {
                        if (isX1OrW1(obj)) {
                            x1ConsumedBeforeRet = true;
                            break;
                        }
                    }
                }
                cur = cur.getPrevious();
                steps++;
            }
        }
        return false;
    }

    private String normalizeArm64Gpr(Object obj) {
        if (!(obj instanceof Register)) return null;
        String rname = ((Register) obj).getName();
        if (rname == null || rname.length() < 2) return null;
        char prefix = rname.charAt(0);
        if (prefix != 'x' && prefix != 'w') return null;
        String tail = rname.substring(1);
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) return null;
        }
        int num = Integer.parseInt(tail);
        if (num < 0 || num > 30) return null;
        return "x" + num;
    }

    private int arm64GprNumber(String canon) {
        if (canon == null || !canon.startsWith("x")) return -1;
        return Integer.parseInt(canon.substring(1));
    }

    private boolean isLikelyStrippedOutlinedHelper(Function fn, java.util.Set<String> incomingRefEntries) {
        if (fn == null || fn.isExternal() || fn.isThunk() || fn.isInline()) return false;
        String lang = currentProgram.getLanguageID().toString();
        if (!lang.startsWith("AARCH64")) return false;
        if (fn.getBody().getNumAddresses() > 128) return false;
        String entry = fn.getEntryPoint().toString();
        if (!incomingRefEntries.contains(entry)) return false;

        boolean hasStackAlloc = false;
        java.util.Set<String> savedCalleeRegs = new java.util.HashSet<>();
        java.util.Set<String> writtenRegs = new java.util.HashSet<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction inst = it.next();
            String mnem = inst.getMnemonicString();
            if (mnem == null) continue;
            mnem = mnem.toLowerCase();
            String compact = inst.toString().toLowerCase().replace(" ", "");

            if ((mnem.equals("sub") && compact.startsWith("subsp,sp,"))
                || (mnem.startsWith("st") && compact.contains("[sp,") && compact.contains("]!"))) {
                hasStackAlloc = true;
            }

            if (!hasStackAlloc) {
                if (mnem.equals("add") && compact.startsWith("addsp,sp,")) {
                    return true;
                }
                if (mnem.startsWith("ld")) {
                    if (compact.contains("[sp],#")) {
                        return true;
                    }
                    if (compact.contains("[sp")) {
                        Object[] results = inst.getResultObjects();
                        if (results != null) {
                            for (Object obj : results) {
                                int num = arm64GprNumber(normalizeArm64Gpr(obj));
                                if (num >= 19 && num <= 30) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }

            if (mnem.startsWith("st") && (compact.contains("[sp") || compact.contains("[x29"))) {
                Object[] inputs = inst.getInputObjects();
                if (inputs != null) {
                    for (Object obj : inputs) {
                        String canon = normalizeArm64Gpr(obj);
                        int num = arm64GprNumber(canon);
                        if (num >= 19 && num <= 30) {
                            savedCalleeRegs.add(canon);
                        }
                    }
                }
            }

            Object[] inputs = inst.getInputObjects();
            if (inputs != null) {
                for (Object obj : inputs) {
                    String canon = normalizeArm64Gpr(obj);
                    int num = arm64GprNumber(canon);
                    if (num >= 9 && num <= 15 && !writtenRegs.contains(canon)) {
                        return true;
                    }
                    if (num >= 19 && num <= 28 && !writtenRegs.contains(canon) && !savedCalleeRegs.contains(canon)) {
                        return true;
                    }
                }
            }

            Object[] results = inst.getResultObjects();
            if (results != null) {
                for (Object obj : results) {
                    String canon = normalizeArm64Gpr(obj);
                    int num = arm64GprNumber(canon);
                    if (canon != null) {
                        if (num >= 19 && num <= 28 && !mnem.startsWith("ld") && !savedCalleeRegs.contains(canon)) {
                            return true;
                        }
                        writtenRegs.add(canon);
                    }
                }
            }

            if (inst.getFlowType().isJump() || inst.getFlowType().isCall() || inst.getFlowType().isTerminal()) {
                break;
            }
        }
        return false;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IllegalArgumentException("Expected output JSON path");
        File output = new File(args[0]);
        int maximum = args.length > 1 ? Integer.parseInt(args[1]) : 3000;
        if (maximum < 1 || maximum > 20000) throw new IllegalArgumentException("Function limit must be 1...20000");
        File parent = output.getParentFile();
        if (parent != null) parent.mkdirs();

        DecompInterface decompiler = new DecompInterface();
        List<Function> orderedFunctions = new ArrayList<>();
        java.util.Map<String, Function> functionByEntry = new java.util.LinkedHashMap<>();
        java.util.Map<String, List<String>> callsByEntry = new java.util.HashMap<>();
        java.util.Map<String, List<String>> graphEdges = new java.util.HashMap<>();
        java.util.Map<String, List<String>> tailJumpEdges = new java.util.HashMap<>();
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && orderedFunctions.size() < maximum && !monitor.isCancelled()) {
            Function function = functions.next();
            String entry = function.getEntryPoint().toString();
            orderedFunctions.add(function);
            functionByEntry.put(entry, function);
            java.util.TreeSet<String> calls = new java.util.TreeSet<>();
            java.util.TreeSet<String> edges = new java.util.TreeSet<>();
            java.util.TreeSet<String> tailJumps = new java.util.TreeSet<>();
            InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
            while (instructions.hasNext() && !monitor.isCancelled()) {
                Instruction instruction = instructions.next();
                Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(instruction.getAddress());
                for (Reference ref : refs) {
                    boolean isCall = ref.getReferenceType().isCall();
                    boolean isTailJump = ref.getReferenceType().isJump();
                    if (!isCall && !isTailJump) continue;
                    Function target = currentProgram.getFunctionManager().getFunctionContaining(ref.getToAddress());
                    if (target == null) continue;
                    String targetEntry = target.getEntryPoint().toString();
                    if (isCall) {
                        calls.add(targetEntry);
                        edges.add(targetEntry);
                    } else if (!targetEntry.equals(entry) && ref.getToAddress().equals(target.getEntryPoint())) {
                        edges.add(targetEntry);
                        tailJumps.add(targetEntry);
                    }
                }
            }
            callsByEntry.put(entry, new ArrayList<>(calls));
            graphEdges.put(entry, new ArrayList<>(edges));
            tailJumpEdges.put(entry, new ArrayList<>(tailJumps));
        }

        // Bottom-up post-order traversal (callees before callers) so committed parameter
        // prototypes propagate into register pass-through wrappers and their call sites.
        List<Function> postOrder = new ArrayList<>(orderedFunctions.size());
        java.util.Set<String> visitedSet = new java.util.HashSet<>();
        for (Function root : orderedFunctions) {
            if (monitor.isCancelled()) break;
            String rootEntry = root.getEntryPoint().toString();
            if (visitedSet.contains(rootEntry)) continue;
            java.util.Deque<String> stack = new java.util.ArrayDeque<>();
            java.util.Deque<Boolean> expanded = new java.util.ArrayDeque<>();
            stack.push(rootEntry);
            expanded.push(Boolean.FALSE);
            while (!stack.isEmpty() && !monitor.isCancelled()) {
                String cur = stack.pop();
                boolean isExpanded = expanded.pop();
                if (isExpanded) {
                    Function fn = functionByEntry.get(cur);
                    if (fn != null) postOrder.add(fn);
                    continue;
                }
                if (!visitedSet.add(cur)) continue;
                stack.push(cur);
                expanded.push(Boolean.TRUE);
                List<String> callees = graphEdges.get(cur);
                if (callees != null) {
                    for (int i = callees.size() - 1; i >= 0; i--) {
                        String callee = callees.get(i);
                        if (!visitedSet.contains(callee) && functionByEntry.containsKey(callee)) {
                            stack.push(callee);
                            expanded.push(Boolean.FALSE);
                        }
                    }
                }
            }
        }

        // Ensure fortified printf-family external/thunk functions are marked variadic
        // so Ghidra recovers ARM64 Darwin stack-passed variadic arguments natively.
        for (Function fn : orderedFunctions) {
            String nm = fn.getName();
            if ("___sprintf_chk".equals(nm) || "__sprintf_chk".equals(nm)
                || "___snprintf_chk".equals(nm) || "__snprintf_chk".equals(nm)) {
                try {
                    if (!fn.hasVarArgs()) {
                        fn.setVarArgs(true);
                    }
                    Function thunked = fn.getThunkedFunction(true);
                    if (thunked != null && !thunked.hasVarArgs()) {
                        thunked.setVarArgs(true);
                    }
                } catch (Exception ignored) {
                    // Best-effort only.
                }
            }
        }

        java.util.Set<String> incomingRefEntries = new java.util.HashSet<>();
        for (List<String> targets : callsByEntry.values()) {
            incomingRefEntries.addAll(targets);
        }
        for (List<String> targets : tailJumpEdges.values()) {
            incomingRefEntries.addAll(targets);
        }

        // Inline compiler-outlined helpers (-moutline OUTLINED_FUNCTION_* and stripped equivalents)
        // so Ghidra splices their P-code into callers instead of emitting non-ABI calls.
        java.util.Set<String> blCallTargets = new java.util.HashSet<>();
        for (Function fn : orderedFunctions) {
            if (fn.isExternal() || fn.isThunk()) continue;
            InstructionIterator cit = currentProgram.getListing().getInstructions(fn.getBody(), true);
            while (cit.hasNext()) {
                Instruction ci = cit.next();
                String cm = ci.getMnemonicString();
                if (cm == null) continue;
                String cml = cm.toLowerCase();
                if (cml.equals("bl") || cml.equals("blr")) {
                    for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(ci.getAddress())) {
                        Function tgt = currentProgram.getFunctionManager().getFunctionContaining(ref.getToAddress());
                        if (tgt != null) {
                            blCallTargets.add(tgt.getEntryPoint().toString());
                        }
                    }
                }
            }
        }
        java.util.Set<String> outlinedInlineEntries = new java.util.HashSet<>();
        for (Function fn : orderedFunctions) {
            if (fn.isExternal() || fn.isThunk()) continue;
            String nm = fn.getName();
            boolean namedOutlined = nm != null && nm.matches("^_?OUTLINED_FUNCTION_\\d+$")
                && fn.getBody().getNumAddresses() <= 256;
            boolean strippedOutlined = !namedOutlined && isLikelyStrippedOutlinedHelper(fn, incomingRefEntries);
            if (namedOutlined || strippedOutlined) {
                try {
                    if (!fn.isInline()) {
                        fn.setInline(true);
                    }
                    if (fn.isInline()) {
                        String entry = fn.getEntryPoint().toString();
                        outlinedInlineEntries.add(entry);
                        // Tail-jump-only outlined helpers ending in `b <target>` (no `ret*`, no `bl` callers)
                        // require hasNoReturn=true so Ghidra's hard inline check accepts CALL_RETURN call sites.
                        if (!blCallTargets.contains(entry) && !fn.hasNoReturn()) {
                            boolean hasRet = false;
                            boolean hasTailBranch = false;
                            InstructionIterator fnInsts = currentProgram.getListing().getInstructions(fn.getBody(), true);
                            while (fnInsts.hasNext()) {
                                Instruction fi = fnInsts.next();
                                String fm = fi.getMnemonicString();
                                String fml = fm == null ? "" : fm.toLowerCase();
                                if (fml.startsWith("ret")) {
                                    hasRet = true;
                                } else if (fml.equals("b")) {
                                    hasTailBranch = true;
                                }
                            }
                            if (!hasRet && hasTailBranch) {
                                fn.setNoReturn(true);
                            }
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }

        // Convert unconditional tail-branches (`b OUTLINED_FUNCTION_*`) into CALL_RETURN flow
        // so Ghidra's decompiler splices the isInline() helper at the branch site too.
        if (!outlinedInlineEntries.isEmpty()) {
            for (Function fn : orderedFunctions) {
                if (fn.isExternal() || fn.isThunk() || fn.isInline()) continue;
                InstructionIterator instIt = currentProgram.getListing().getInstructions(fn.getBody(), true);
                while (instIt.hasNext() && !monitor.isCancelled()) {
                    Instruction inst = instIt.next();
                    if (!inst.getFlowType().isJump() || inst.getFlowType().isConditional()) continue;
                    Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(inst.getAddress());
                    for (Reference ref : refs) {
                        if (!ref.getReferenceType().isJump()) continue;
                        Function target = currentProgram.getFunctionManager().getFunctionAt(ref.getToAddress());
                        if (target != null && !target.equals(fn) && target.isInline()) {
                            try {
                                if (inst.getFlowOverride() == FlowOverride.NONE) {
                                    inst.setFlowOverride(FlowOverride.CALL_RETURN);
                                }
                            } catch (Exception ignored) {
                            }
                            break;
                        }
                    }
                }
            }
        }

        java.util.Set<String> wrapperTargets = new java.util.HashSet<>();
        java.util.Set<String> mutualRecursionNodes = new java.util.HashSet<>();
        for (Function fn : orderedFunctions) {
            if (fn.isExternal() || fn.isThunk() || fn.isInline()) continue;
            String fnEntry = fn.getEntryPoint().toString();
            List<String> edges = graphEdges.get(fnEntry);
            if (edges != null) {
                for (String edge : edges) {
                    if (!edge.equals(fnEntry)) {
                        List<String> backEdges = graphEdges.get(edge);
                        if (backEdges != null && backEdges.contains(fnEntry)) {
                            Function target = functionByEntry.get(edge);
                            if (target != null && !target.isExternal() && !target.isThunk() && !target.isInline()) {
                                mutualRecursionNodes.add(fnEntry);
                                mutualRecursionNodes.add(edge);
                                wrapperTargets.add(fnEntry);
                                wrapperTargets.add(edge);
                            }
                        }
                    }
                }
            }
            if (fn.getBody().getNumAddresses() <= 128) {
                if (edges == null || edges.isEmpty()) continue;
                List<String> internalEdges = new ArrayList<>();
                for (String edge : edges) {
                    Function target = functionByEntry.get(edge);
                    if (target != null && !target.isExternal() && !target.isThunk() && !target.isInline()) {
                        internalEdges.add(edge);
                    }
                }
                if (internalEdges.size() >= 1 && internalEdges.size() <= 2) {
                    wrapperTargets.add(fnEntry);
                    wrapperTargets.addAll(internalEdges);
                }
            }
        }

        java.util.Map<String, String> rowByEntry = new java.util.HashMap<>();
        java.util.Map<String, String> decompiledCodeByEntry = new java.util.HashMap<>();
        List<Function> deferredInlineFunctions = new ArrayList<>();
        try {
            if (orderedFunctions.size() > PARALLEL_DECOMPILE_THRESHOLD) {
                List<Function> nonInlineFunctions = new ArrayList<>(orderedFunctions.size());
                for (Function function : orderedFunctions) {
                    if (monitor.isCancelled()) break;
                    if (function.isInline()) {
                        deferredInlineFunctions.add(function);
                    } else {
                        nonInlineFunctions.add(function);
                    }
                }
                final int totalToDecompile = nonInlineFunctions.size();
                final AtomicInteger completedCounter = new AtomicInteger(0);
                final long minAddrOffset = currentProgram.getMinAddress().getOffset();
                final ThreadLocal<Function> activeFunction = new ThreadLocal<>();
                DecompilerCallback<ExportRow> callback = new DecompilerCallback<ExportRow>(
                    currentProgram,
                    new DecompileConfigurer() {
                        @Override
                        public void configure(DecompInterface iface) {
                            iface.toggleCCode(true);
                            iface.toggleSyntaxTree(true);
                        }
                    }
                ) {
                    @Override
                    public ExportRow process(Function f, TaskMonitor m) throws Exception {
                        activeFunction.set(f);
                        try {
                            return super.process(f, m);
                        } finally {
                            activeFunction.remove();
                        }
                    }

                    @Override
                    public ExportRow process(DecompileResults result, TaskMonitor m) throws Exception {
                        Function function = activeFunction.get();
                        if (function == null && result != null) {
                            function = result.getFunction();
                        }
                        if (function == null || m.isCancelled()) return null;
                        String entry = function.getEntryPoint().toString();
                        long relativeOffset = function.getEntryPoint().getOffset() - minAddrOffset;
                        String relative = "0x" + Long.toHexString(relativeOffset).replaceFirst("(?i)^0x", "").toUpperCase();
                        List<String> calls = callsByEntry.getOrDefault(entry, Collections.emptyList());
                        ExportRow row = buildExportRow(function, entry, relative, calls, result);
                        int done = completedCounter.incrementAndGet();
                        if (done % 100 == 0) {
                            println("UNBIN_PROGRESS functions=" + done + " total=" + totalToDecompile);
                        }
                        return row;
                    }
                };
                callback.setTimeout(5);
                try {
                    List<ExportRow> parallelRows = ParallelDecompiler.decompileFunctions(callback, nonInlineFunctions, monitor);
                    for (ExportRow row : parallelRows) {
                        if (row == null) continue;
                        rowByEntry.put(row.entry, row.rowJson);
                        if (row.cCode != null) {
                            decompiledCodeByEntry.put(row.entry, row.cCode);
                        }
                    }
                } finally {
                    callback.dispose();
                }
                decompiler.openProgram(currentProgram);
            } else {
                decompiler.openProgram(currentProgram);
                int visited = 0;
                final int totalSeq = postOrder.size();
                for (Function function : postOrder) {
                    if (monitor.isCancelled()) break;
                    if (function.isInline()) {
                        deferredInlineFunctions.add(function);
                        continue;
                    }
                    visited++;
                    String entry = function.getEntryPoint().toString();
                    long relativeOffset = function.getEntryPoint().getOffset() - currentProgram.getMinAddress().getOffset();
                    String relative = "0x" + Long.toHexString(relativeOffset).replaceFirst("(?i)^0x", "").toUpperCase();
                    List<String> calls = callsByEntry.getOrDefault(entry, Collections.emptyList());
                    DecompileResults result = decompiler.decompileFunction(function, 8, monitor);
                    if (monitor.isCancelled()) break;
                    if (result != null && result.decompileCompleted() && result.getHighFunction() != null
                        && !function.isExternal() && !function.isThunk() && !function.isInline()
                        && function.getSignatureSource() == SourceType.DEFAULT
                        && returnsArm64PairInX0X1(function)) {
                        try {
                            HighFunctionDBUtil.commitParamsToDatabase(
                                result.getHighFunction(),
                                true,
                                HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT,
                                SourceType.ANALYSIS
                            );
                            function.setReturnType(UnsignedInteger16DataType.dataType, SourceType.USER_DEFINED);
                            DecompileResults refined = decompiler.decompileFunction(function, 8, monitor);
                            if (refined != null && refined.decompileCompleted() && refined.getDecompiledFunction() != null) {
                                result = refined;
                            }
                        } catch (Exception ignored) {
                        }
                    }
                    if (result != null && result.decompileCompleted() && result.getHighFunction() != null) {
                        HighFunction highFunction = result.getHighFunction();
                        int numParams = highFunction.getFunctionPrototype().getNumParams();
                        boolean shouldCommitParams =
                            (wrapperTargets.contains(entry) && numParams > 0 && numParams <= 6)
                            || (numParams == 7);
                        if (!function.isExternal() && !function.isThunk() && !function.isInline()
                            && function.getSignatureSource() == SourceType.DEFAULT
                            && shouldCommitParams) {
                            try {
                                HighFunctionDBUtil.commitParamsToDatabase(
                                    highFunction,
                                    true,
                                    HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT,
                                    SourceType.ANALYSIS
                                );
                            } catch (Exception ignored) {
                            }
                        }
                    }
                    ExportRow row = buildExportRow(function, entry, relative, calls, result);
                    rowByEntry.put(entry, row.rowJson);
                    if (row.cCode != null) {
                        decompiledCodeByEntry.put(entry, row.cCode);
                    }
                    if (visited % 100 == 0) println("UNBIN_PROGRESS functions=" + visited + " total=" + totalSeq);
                }
                // Re-decompile mutually recursive functions now that both sides have committed prototypes.
                for (String mrEntry : mutualRecursionNodes) {
                    if (monitor.isCancelled()) break;
                    Function function = functionByEntry.get(mrEntry);
                    if (function == null) continue;
                    DecompileResults refined = decompiler.decompileFunction(function, 8, monitor);
                    if (refined != null && refined.decompileCompleted() && refined.getDecompiledFunction() != null) {
                        String cCode = refined.getDecompiledFunction().getC();
                        if (cCode != null && !cCode.isEmpty()) {
                            decompiledCodeByEntry.put(mrEntry, cCode);
                            String oldRow = rowByEntry.get(mrEntry);
                            if (oldRow != null) {
                                int pcIdx = oldRow.indexOf(",\"pseudocode\":");
                                int prIdx = oldRow.indexOf(",\"parameters\":[");
                                if (pcIdx >= 0 && prIdx > pcIdx) {
                                    String updatedRow = oldRow.substring(0, pcIdx)
                                        + ",\"pseudocode\":" + quote(cCode)
                                        + oldRow.substring(prIdx);
                                    rowByEntry.put(mrEntry, updatedRow);
                                }
                            }
                        }
                    }
                }
            }
            // Export an isInline() function only if at least one caller's pseudocode still references it (single-pass O(N)).
            java.util.Set<String> calledIdentifiers = new java.util.HashSet<>();
            if (!deferredInlineFunctions.isEmpty() && !monitor.isCancelled()) {
                Pattern callIdPat = Pattern.compile("(?:^|[^A-Za-z0-9_$])([A-Za-z0-9_$]+)\\s*\\(");
                for (String callerCode : decompiledCodeByEntry.values()) {
                    if (monitor.isCancelled()) break;
                    Matcher matcher = callIdPat.matcher(callerCode);
                    while (matcher.find()) {
                        calledIdentifiers.add(matcher.group(1));
                    }
                }
            }
            for (Function inlineFn : deferredInlineFunctions) {
                if (monitor.isCancelled()) break;
                String inlineName = inlineFn.getName();
                if (inlineName == null || inlineName.isEmpty()) continue;
                String bareName = inlineName.startsWith("_") ? inlineName.substring(1) : inlineName;
                boolean stillReferenced = calledIdentifiers.contains(inlineName)
                    || (!bareName.isEmpty() && calledIdentifiers.contains(bareName));
                if (!stillReferenced) continue;
                String entry = inlineFn.getEntryPoint().toString();
                long relativeOffset = inlineFn.getEntryPoint().getOffset() - currentProgram.getMinAddress().getOffset();
                String relative = "0x" + Long.toHexString(relativeOffset).replaceFirst("(?i)^0x", "").toUpperCase();
                List<String> calls = callsByEntry.getOrDefault(entry, Collections.emptyList());
                DecompileResults result = decompiler.decompileFunction(inlineFn, 8, monitor);
                ExportRow row = buildExportRow(inlineFn, entry, relative, calls, result);
                rowByEntry.put(entry, row.rowJson);
            }
        } finally {
            decompiler.dispose();
        }
        List<String> rows = new ArrayList<>(orderedFunctions.size());
        for (Function function : orderedFunctions) {
            String row = rowByEntry.get(function.getEntryPoint().toString());
            if (row != null) rows.add(row);
        }
        if (monitor.isCancelled()) {
            println("UNBIN_CANCELLED");
            return;
        }
        List<String> stringRows = new ArrayList<>();
        int maxStrings = 2000;
        DataIterator definedData = currentProgram.getListing().getDefinedData(true);
        while (definedData.hasNext() && stringRows.size() < maxStrings && !monitor.isCancelled()) {
            Data data = definedData.next();
            if (!data.hasStringValue()) continue;
            Object rawValue = data.getValue();
            if (!(rawValue instanceof String)) continue;
            String text = (String) rawValue;
            if (text.isEmpty()) continue;
            if (text.length() > 512) text = text.substring(0, 512);
            String addr = data.getAddress().toString();
            long relOff = data.getAddress().getOffset() - currentProgram.getMinAddress().getOffset();
            String relStr = "0x" + Long.toHexString(relOff).replaceFirst("(?i)^0x", "").toUpperCase();
            java.util.TreeSet<String> refFuncs = new java.util.TreeSet<>();
            ReferenceIterator refsTo = currentProgram.getReferenceManager().getReferencesTo(data.getAddress());
            while (refsTo.hasNext() && !monitor.isCancelled()) {
                Reference ref = refsTo.next();
                Function refFunc = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (refFunc != null) refFuncs.add(refFunc.getEntryPoint().toString());
            }
            StringBuilder srow = new StringBuilder("{");
            srow.append("\"address\":").append(quote(addr)).append(',');
            srow.append("\"imageRelativeOffset\":").append(quote(relStr)).append(',');
            srow.append("\"value\":").append(quote(text)).append(',');
            srow.append("\"referencingFunctions\":[");
            int idx = 0;
            for (String fnAddr : refFuncs) { if (idx++ > 0) srow.append(','); srow.append(quote(fnAddr)); }
            srow.append("]}");
            stringRows.add(srow.toString());
        }
        if (monitor.isCancelled()) {
            println("UNBIN_CANCELLED");
            return;
        }
        File tempOutput = new File(parent != null ? parent : new File("."), output.getName() + ".tmp");
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(tempOutput), StandardCharsets.UTF_8)) {
            writer.write("{\"schemaVersion\":1,\"program\":");
            writer.write(quote(currentProgram.getName()));
            writer.write(",\"languageID\":"); writer.write(quote(currentProgram.getLanguageID().toString()));
            writer.write(",\"compilerSpecID\":"); writer.write(quote(currentProgram.getCompilerSpec().getCompilerSpecID().toString()));
            writer.write(",\"truncated\":"); writer.write(Boolean.toString(functions.hasNext()));
            writer.write(",\"sha256\":\"\"");
            writer.write(",\"functions\":[");
            for (int i = 0; i < rows.size(); i++) { if (i > 0) writer.write(','); writer.write(rows.get(i)); }
            writer.write("],\"strings\":[");
            for (int i = 0; i < stringRows.size(); i++) { if (i > 0) writer.write(','); writer.write(stringRows.get(i)); }
            writer.write("]}");
        }
        try {
            Files.move(tempOutput.toPath(), output.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception atomicUnsupported) {
            Files.move(tempOutput.toPath(), output.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        println("UNBIN_EXPORTED functions=" + rows.size() + " path=" + output.getAbsolutePath());
    }
}
