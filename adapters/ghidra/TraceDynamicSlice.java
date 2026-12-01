// Executes a bounded function in Ghidra's P-code emulator and records dynamic
// register/stack data/control dependencies and bounded in-image calls. Unsupported flows fail closed.
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.io.File;
import java.io.FileWriter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class TraceDynamicSlice extends GhidraScript {
    private static final class Event {
        String id, offset, function;
        int sequence;
        List<String> reads = new ArrayList<>(), writes = new ArrayList<>();
        Event(String id, int sequence, String offset, String function) {
            this.id=id; this.sequence=sequence; this.offset=offset; this.function=function;
        }
    }
    private static final class Edge {
        String source, target, kind, variable;
        Edge(String s, String t, String k, String v) { source=s; target=t; kind=k; variable=v; }
    }
    private static final class CallFrame {
        long returnOffset;
        String callEventID;
        CallFrame(long returnOffset, String callEventID) {
            this.returnOffset=returnOffset; this.callEventID=callEventID;
        }
    }

    private final List<Event> events = new ArrayList<>();
    private final List<Edge> edges = new ArrayList<>();
    private final List<String> executedOffsets = new ArrayList<>();
    private final Map<String,String> lastWriter = new HashMap<>();
    private final Map<String,Integer> eventSequence = new HashMap<>();
    private final Map<String,BigInteger> concreteValues = new HashMap<>();
    private final List<String> activeControls = new ArrayList<>();
    private final List<CallFrame> callFrames = new ArrayList<>();
    private int sequence = 0;
    private long imageBase;

    private static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i=0; i<value.length(); i++) {
            char c=value.charAt(i);
            if (c=='\\' || c=='\"') out.append('\\').append(c);
            else if (c=='\n') out.append("\\n");
            else if (c=='\r') out.append("\\r");
            else if (c=='\t') out.append("\\t");
            else if (c<0x20) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('\"').toString();
    }
    private static String array(List<String> values) {
        StringBuilder out=new StringBuilder("[");
        for (int i=0; i<values.size(); i++) { if (i>0) out.append(','); out.append(quote(values.get(i))); }
        return out.append(']').toString();
    }
    private String relative(Address address) {
        return "0x" + Long.toHexString(address.getOffset()-imageBase).toUpperCase();
    }
    private static String key(Varnode node, long instructionOffset, int opIndex) {
        if (node == null || node.isConstant()) return null;
        String kind=node.isRegister()?"reg":node.isUnique()?"unique":node.isAddress()?"mem":"other";
        if (kind.equals("mem") || kind.equals("other")) return null;
        String scope=node.isUnique()?Long.toHexString(instructionOffset)+":" : "";
        return kind+":"+scope+Long.toHexString(node.getAddress().getOffset())+":"+node.getSize();
    }
    private static BigInteger mask(int size) {
        return BigInteger.ONE.shiftLeft(size*8).subtract(BigInteger.ONE);
    }
    private BigInteger concrete(Varnode node, long instructionOffset, int opIndex, EmulatorHelper helper) {
        if (node == null) return null;
        if (node.isConstant()) return new BigInteger(Long.toUnsignedString(node.getOffset()));
        if (node.isAddress()) return new BigInteger(Long.toUnsignedString(node.getAddress().getOffset()));
        if (node.isRegister()) {
            Register register=currentProgram.getLanguage().getRegister(node.getAddress(),node.getSize());
            return register==null?null:helper.readRegister(register);
        }
        String variable=key(node,instructionOffset,opIndex);
        return variable==null?null:concreteValues.get(variable);
    }
    private BigInteger evaluate(PcodeOp op, List<BigInteger> values) {
        if (op.getOutput()==null || values.contains(null)) return null;
        BigInteger a=values.size()>0?values.get(0):null;
        BigInteger b=values.size()>1?values.get(1):null;
        BigInteger result=null;
        switch (op.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INT_ZEXT: result=a; break;
            case PcodeOp.INT_ADD: if (a!=null && b!=null) result=a.add(b); break;
            case PcodeOp.INT_SUB: if (a!=null && b!=null) result=a.subtract(b); break;
            case PcodeOp.INT_MULT: if (a!=null && b!=null) result=a.multiply(b); break;
            case PcodeOp.INT_AND: if (a!=null && b!=null) result=a.and(b); break;
            case PcodeOp.INT_OR: if (a!=null && b!=null) result=a.or(b); break;
            case PcodeOp.INT_XOR: if (a!=null && b!=null) result=a.xor(b); break;
            case PcodeOp.PTRADD:
                if (a!=null && b!=null && values.size()>2) result=a.add(b.multiply(values.get(2)));
                break;
            case PcodeOp.PTRSUB: if (a!=null && b!=null) result=a.add(b); break;
            default: break;
        }
        return result==null?null:result.and(mask(op.getOutput().getSize()));
    }
    private String memoryByte(long address) { return "mem:"+Long.toHexString(address)+":1"; }
    private boolean isStackAddress(long address, int size) {
        long low=0x7ffd0000L, high=0x7ffe0000L;
        return size>0 && size<=16 && address>=low && address<=high-size;
    }
    private boolean isImageMemoryRange(long address, int size, boolean write) {
        if (size<1 || size>16 || address<0 || address>Long.MAX_VALUE-(size-1)) return false;
        Address start=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(address);
        Address end=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(address+size-1);
        MemoryBlock block=currentProgram.getMemory().getBlock(start);
        return block!=null && block.contains(start) && block.contains(end)
            && (write?block.isWrite():block.isRead());
    }
    private boolean isTrackedMemoryRange(long address, int size, boolean write) {
        return isStackAddress(address,size) || isImageMemoryRange(address,size,write);
    }
    private BigInteger loadConcrete(EmulatorHelper helper, long address, int size) throws Exception {
        if (!isTrackedMemoryRange(address,size,false))
            throw new IllegalStateException("LOAD is limited to the bounded stack or readable in-image memory at 0x"
                +Long.toHexString(address)+" size="+size);
        Address memory=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(address);
        byte[] bytes=helper.readMemory(memory,size);
        if (bytes==null || bytes.length!=size)
            throw new IllegalStateException("Cannot read the complete bounded memory range at 0x"
                +Long.toHexString(address)+" size="+size);
        BigInteger value=BigInteger.ZERO;
        if (currentProgram.getMemory().isBigEndian()) {
            for (byte b:bytes) value=value.shiftLeft(8).or(BigInteger.valueOf(b&0xff));
        } else {
            for (int i=bytes.length-1;i>=0;i--) value=value.shiftLeft(8).or(BigInteger.valueOf(bytes[i]&0xff));
        }
        return value;
    }
    private Event newEvent(String id, Address pc, Function function) {
        Event event=new Event(id, sequence++, relative(pc), function.getName());
        events.add(event);
        eventSequence.put(event.id, event.sequence);
        return event;
    }
    private void addRead(Event event, String variable) {
        if (variable == null || event.reads.contains(variable)) return;
        event.reads.add(variable);
        String source=lastWriter.get(variable);
        if (source != null && !source.equals(event.id)) edges.add(new Edge(source,event.id,"data",variable));
    }
    private void applyControl(Event event) {
        for (String controlEventID : activeControls)
            edges.add(new Edge(controlEventID,event.id,"control","control:"+controlEventID));
    }

    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if (args.length<4) throw new IllegalArgumentException("Expected output, function name, x0 input and max steps");
        File output=new File(args[0]);
        String functionName=args[1];
        long input=Long.parseUnsignedLong(args[2]);
        int maxSteps=Integer.parseInt(args[3]);
        if (maxSteps<1 || maxSteps>2000) throw new IllegalArgumentException("Step limit must be 1...2000");
        if (!currentProgram.getLanguageID().getIdAsString().startsWith("AARCH64"))
            throw new IllegalArgumentException("Only AArch64 P-code emulation is supported");
        imageBase=currentProgram.getMinAddress().getOffset();
        Function function=null;
        String normalizedAddr=functionName.toLowerCase().startsWith("0x") ? functionName.substring(2).toLowerCase() : null;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(functionName) || f.getName().equals("_"+functionName)) { function=f; break; }
            if (normalizedAddr != null && f.getEntryPoint().toString().replaceFirst("^0x", "").equalsIgnoreCase(normalizedAddr)) {
                function=f; break;
            }
        }
        if (function==null) throw new IllegalArgumentException("Function not found: "+functionName);
        Register x0=currentProgram.getLanguage().getRegister("x0");
        Register pcRegister=currentProgram.getLanguage().getProgramCounter();
        if (x0==null || pcRegister==null) throw new IllegalArgumentException("AArch64 x0/PC register unavailable");

        String inputID="input-x0";
        Event inputEvent=newEvent(inputID,function.getEntryPoint(),function);
        String inputKey="reg:"+Long.toHexString(x0.getAddress().getOffset())+":"+x0.getNumBytes();
        inputEvent.writes.add(inputKey); lastWriter.put(inputKey,inputID);
        long sentinel=0x7fff0000L;
        int transaction=currentProgram.startTransaction("Map bounded P-code stack");
        try {
            MemoryBlock stack=currentProgram.getMemory().createInitializedBlock("REVO_PCODE_STACK",
                currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x7ffd0000L),
                0x10000L,(byte)0,monitor,false);
            stack.setRead(true); stack.setWrite(true);
        } finally { currentProgram.endTransaction(transaction,true); }
        EmulatorHelper helper=new EmulatorHelper(currentProgram);
        int instructionCount=0;
        Address lastInstructionAddress=function.getEntryPoint();
        try {
            helper.writeRegister(x0, BigInteger.valueOf(input));
            helper.writeRegister("sp",0x7ffdfff0L);
            helper.writeRegister("x29",0L);
            helper.writeRegister("x30",sentinel);
            helper.writeRegister(pcRegister,function.getEntryPoint().getOffset());
            boolean returnedToSentinel=false;
            while (instructionCount<maxSteps && !monitor.isCancelled()) {
                Address pc=helper.getExecutionAddress();
                if (pc!=null && pc.getOffset()==sentinel) { returnedToSentinel=true; break; }
                if (pc!=null && !callFrames.isEmpty()
                    && pc.getOffset()==callFrames.get(callFrames.size()-1).returnOffset) {
                    CallFrame frame=callFrames.remove(callFrames.size()-1);
                    activeControls.remove(frame.callEventID);
                }
                Instruction instruction=currentProgram.getListing().getInstructionAt(pc);
                if (instruction==null) throw new IllegalStateException("Execution left decoded code at "+pc);
                executedOffsets.add(relative(pc));
                lastInstructionAddress=pc;
                PcodeOp[] ops=instruction.getPcode();
                PcodeOp callOp=null;
                for (PcodeOp op:ops) {
                    if (op.getOpcode()==PcodeOp.CALL || op.getOpcode()==PcodeOp.CALLIND) {
                        if (callOp!=null) throw new IllegalStateException("Multiple calls in one instruction are unsupported at "+pc);
                        callOp=op;
                    }
                    if (op.getOpcode()==PcodeOp.CALLOTHER)
                        throw new IllegalStateException("Unsupported user operation at "+pc);
                }
                long callTargetOffset=-1;
                if (callOp!=null) {
                    if (callFrames.size()>=8) throw new IllegalStateException("Call depth limit reached at "+pc);
                    BigInteger targetValue=concrete(callOp.getInput(0),pc.getOffset(),0,helper);
                    if (targetValue==null || targetValue.bitLength()>63)
                        throw new IllegalStateException("Cannot resolve concrete call target at "+pc);
                    callTargetOffset=targetValue.longValue();
                    Address target=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(callTargetOffset);
                    Function callee=currentProgram.getFunctionManager().getFunctionAt(target);
                    if (callee==null || callee.isExternal() || !callee.getEntryPoint().equals(target))
                        throw new IllegalStateException("Call target is not a defined in-image function at "+pc);
                    if (instruction.getFallThrough()==null)
                        throw new IllegalStateException("Call instruction has no fall-through address at "+pc);
                }
                for (int index=0; index<ops.length; index++) {
                    PcodeOp op=ops[index];
                    Function eventFunction=currentProgram.getFunctionManager().getFunctionContaining(pc);
                    if (eventFunction==null) eventFunction=function;
                    Event event=newEvent("p"+instructionCount+"-o"+index,pc,eventFunction);
                    int first=op.getOpcode()==PcodeOp.CBRANCH?1:op.getOpcode()==PcodeOp.LOAD?1:0;
                    List<BigInteger> inputValues=new ArrayList<>();
                    for (int i=0; i<op.getNumInputs(); i++)
                        inputValues.add(concrete(op.getInput(i),pc.getOffset(),index,helper));
                    for (int i=first; i<op.getNumInputs(); i++) addRead(event,key(op.getInput(i),pc.getOffset(),index));
                    if (op.getOpcode()==PcodeOp.LOAD) {
                        BigInteger addressValue=inputValues.size()>1?inputValues.get(1):null;
                        if (addressValue==null || addressValue.bitLength()>63)
                            throw new IllegalStateException("Cannot resolve concrete LOAD address at "+pc);
                        long address=addressValue.longValue();
                        if (!isTrackedMemoryRange(address,op.getOutput().getSize(),false))
                            throw new IllegalStateException("LOAD is limited to the bounded stack or readable in-image memory at "+pc
                                +" address="+addressValue+" size="+op.getOutput().getSize());
                        for (int byteIndex=0;byteIndex<op.getOutput().getSize();byteIndex++)
                            addRead(event,memoryByte(address+byteIndex));
                        BigInteger loaded=loadConcrete(helper,address,op.getOutput().getSize());
                        String loadOutput=key(op.getOutput(),pc.getOffset(),index);
                        if (loadOutput!=null) concreteValues.put(loadOutput,loaded);
                    }
                    if (op.getOpcode()==PcodeOp.STORE) {
                        BigInteger addressValue=inputValues.size()>1?inputValues.get(1):null;
                        int size=op.getInput(2).getSize();
                        if (addressValue==null || addressValue.bitLength()>63
                            || !isTrackedMemoryRange(addressValue.longValue(),size,true))
                            throw new IllegalStateException("STORE is limited to the bounded stack or writable in-image memory at "+pc
                                +" address="+addressValue+" size="+size);
                        for (int byteIndex=0;byteIndex<size;byteIndex++) {
                            String variable=memoryByte(addressValue.longValue()+byteIndex);
                            event.writes.add(variable); lastWriter.put(variable,event.id);
                        }
                        applyControl(event);
                    }
                    Varnode out=op.getOutput();
                    String outputKey=key(out,pc.getOffset(),index);
                    if (outputKey!=null) {
                        event.writes.add(outputKey); applyControl(event); lastWriter.put(outputKey,event.id);
                        BigInteger value=evaluate(op,inputValues);
                        if (value!=null) concreteValues.put(outputKey,value);
                    }
                    if (op.getOpcode()==PcodeOp.CBRANCH) {
                        String condition="control:"+event.id;
                        event.writes.add(condition); activeControls.add(event.id); lastWriter.put(condition,event.id);
                    }
                    if (op==callOp) {
                        String condition="control:"+event.id;
                        event.writes.add(condition); activeControls.add(event.id); lastWriter.put(condition,event.id);
                        callFrames.add(new CallFrame(instruction.getFallThrough().getOffset(),event.id));
                    }
                }
                if (!helper.step(monitor)) throw new IllegalStateException("P-code emulation stopped: "+helper.getLastError());
                if (callOp!=null) {
                    Address next=helper.getExecutionAddress();
                    if (next==null || next.getOffset()!=callTargetOffset)
                        throw new IllegalStateException("Emulator did not enter the validated call target at "+pc);
                }
                instructionCount++;
            }
            Address stop=helper.getExecutionAddress();
            if (stop!=null && stop.getOffset()==sentinel) returnedToSentinel=true;
            if (!returnedToSentinel) throw new IllegalStateException("Step limit or cancellation reached before return");
            BigInteger result=helper.readRegister("x0");
            Event observation=newEvent("return-value",lastInstructionAddress,function);
            // P-code may write a narrower alias (e.g. w0 vs x0); resolve the latest overlapping x0 register writer by event sequence.
            String latest=null;
            int latestSeq=-1;
            String x0Prefix="reg:"+Long.toHexString(x0.getAddress().getOffset())+":";
            for (Map.Entry<String,String> entry:lastWriter.entrySet()) {
                if (entry.getKey().startsWith(x0Prefix)) {
                    Integer seq=eventSequence.get(entry.getValue());
                    int seqVal=(seq!=null)?seq:-1;
                    if (latest==null || seqVal>latestSeq) {
                        latest=entry.getKey();
                        latestSeq=seqVal;
                    }
                }
            }
            if (latest!=null) { observation.reads.clear(); addRead(observation,latest); }
            observation.writes.add("return.value"); applyControl(observation);
            output.getParentFile().mkdirs();
            try (FileWriter writer=new FileWriter(output)) {
                writer.write("{\"schemaVersion\":1,\"method\":\"Ghidra P-code emulator\",\"function\":");
                writer.write(quote(function.getName())); writer.write(",\"functionOffset\":");
                writer.write(quote(relative(function.getEntryPoint()))); writer.write(",\"inputX0\":");
                writer.write(quote(Long.toUnsignedString(input))); writer.write(",\"returnX0\":");
                writer.write(quote(result.toString())); writer.write(",\"instructionCount\":");
                writer.write(Integer.toString(instructionCount)); writer.write(",\"executedImageRelativeOffsets\":");
                writer.write(array(executedOffsets)); writer.write(",\"criterionEventID\":\"return-value\",\"criterionVariable\":\"return.value\",\"events\":[");
                for (int i=0;i<events.size();i++) { Event e=events.get(i); if (i>0) writer.write(',');
                    writer.write("{\"id\":"+quote(e.id)+",\"sequence\":"+e.sequence+",\"imageRelativeOffset\":"+quote(e.offset)+",\"functionID\":"+quote(e.function)+",\"reads\":"+array(e.reads)+",\"writes\":"+array(e.writes)+"}"); }
                writer.write("],\"edges\":[");
                for (int i=0;i<edges.size();i++) { Edge e=edges.get(i); if (i>0) writer.write(',');
                    writer.write("{\"sourceEventID\":"+quote(e.source)+",\"targetEventID\":"+quote(e.target)+",\"kind\":"+quote(e.kind)+",\"variable\":"+quote(e.variable)+"}"); }
                writer.write("]}");
            }
            println("REVO_DYNAMIC_TRACE instructions="+instructionCount+" events="+events.size()+" return="+result);
        } finally { helper.dispose(); }
    }
}
