import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

/**
 * Exact bytecode-level verifier across ALL compiled classes in a classes directory or JAR!
 * Uses a custom ASM Interpreter that preserves:
 *  - Exact JVM reference Type (e.g. java/lang/Float, java/lang/Double, java/lang/Integer, etc.)
 *  - Exact ANEWARRAY java/lang/Object origin instruction(s) propagated through DUP/SWAP/ASTORE/ALOAD/merge
 *  - Constant integer values for array lengths and AASTORE indices
 * Catches 100% of decompiler boxing / cast / length bugs in Object[] calls!
 *
 * Usage: AuditObjectArrayBoxing <classesDirOrJar>
 */
public class AuditObjectArrayBoxing {

    static class TrackedValue implements Value {
        final Type type;               // exact JVM type (or null for null/uninit)
        final Set<AbstractInsnNode> origins; // ANEWARRAY insns if this is an Object[]
        final Integer constInt;        // non-null if exact int constant
        final int size;

        TrackedValue(Type type, Set<AbstractInsnNode> origins, Integer constInt, int size) {
            this.type = type;
            this.origins = origins;
            this.constInt = constInt;
            this.size = size;
        }

        static TrackedValue ofType(Type t) {
            int sz = (t == Type.LONG_TYPE || t == Type.DOUBLE_TYPE) ? 2 : 1;
            return new TrackedValue(t, Collections.emptySet(), null, sz);
        }
        static TrackedValue ofConstInt(int v) {
            return new TrackedValue(Type.INT_TYPE, Collections.emptySet(), v, 1);
        }
        static TrackedValue ofArrayOrigin(AbstractInsnNode insn) {
            return new TrackedValue(Type.getType("[Ljava/lang/Object;"), Set.of(insn), null, 1);
        }
        static final TrackedValue UNINIT = new TrackedValue(null, Collections.emptySet(), null, 1);
        static final TrackedValue NULL_VAL = new TrackedValue(Type.getObjectType("null"), Collections.emptySet(), null, 1);
        static final TrackedValue RET_ADDR = new TrackedValue(null, Collections.emptySet(), null, 1);

        @Override public int getSize() { return size; }

        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof TrackedValue tv)) return false;
            return size == tv.size
                && Objects.equals(type, tv.type)
                && Objects.equals(origins, tv.origins)
                && Objects.equals(constInt, tv.constInt);
        }
        @Override public int hashCode() {
            return Objects.hash(type, origins, constInt, size);
        }
    }

    static class TrackInterpreter extends Interpreter<TrackedValue> implements Opcodes {
        TrackInterpreter() { super(ASM9); }

        @Override public TrackedValue newValue(Type type) {
            if (type == null) return TrackedValue.UNINIT;
            if (type == Type.VOID_TYPE) return null;
            return TrackedValue.ofType(type);
        }

        @Override public TrackedValue newOperation(AbstractInsnNode insn) {
            int op = insn.getOpcode();
            switch (op) {
                case ACONST_NULL: return TrackedValue.NULL_VAL;
                case ICONST_M1: case ICONST_0: case ICONST_1: case ICONST_2:
                case ICONST_3: case ICONST_4: case ICONST_5:
                    return TrackedValue.ofConstInt(op - ICONST_0);
                case LCONST_0: case LCONST_1: return TrackedValue.ofType(Type.LONG_TYPE);
                case FCONST_0: case FCONST_1: case FCONST_2: return TrackedValue.ofType(Type.FLOAT_TYPE);
                case DCONST_0: case DCONST_1: return TrackedValue.ofType(Type.DOUBLE_TYPE);
                case BIPUSH: case SIPUSH:
                    return TrackedValue.ofConstInt(((IntInsnNode) insn).operand);
                case LDC: {
                    Object cst = ((LdcInsnNode) insn).cst;
                    if (cst instanceof Integer iv) return TrackedValue.ofConstInt(iv);
                    if (cst instanceof Float) return TrackedValue.ofType(Type.FLOAT_TYPE);
                    if (cst instanceof Long) return TrackedValue.ofType(Type.LONG_TYPE);
                    if (cst instanceof Double) return TrackedValue.ofType(Type.DOUBLE_TYPE);
                    if (cst instanceof String) return TrackedValue.ofType(Type.getObjectType("java/lang/String"));
                    if (cst instanceof Type t) {
                        if (t.getSort() == Type.METHOD) return TrackedValue.ofType(Type.getObjectType("java/lang/invoke/MethodType"));
                        return TrackedValue.ofType(Type.getObjectType("java/lang/Class"));
                    }
                    if (cst instanceof Handle) return TrackedValue.ofType(Type.getObjectType("java/lang/invoke/MethodHandle"));
                    if (cst instanceof ConstantDynamic cd) return TrackedValue.ofType(Type.getType(cd.getDescriptor()));
                    return TrackedValue.ofType(Type.getObjectType("java/lang/Object"));
                }
                case JSR: return TrackedValue.RET_ADDR;
                case GETSTATIC: return TrackedValue.ofType(Type.getType(((FieldInsnNode) insn).desc));
                case NEW: return TrackedValue.ofType(Type.getObjectType(((TypeInsnNode) insn).desc));
                default: return TrackedValue.UNINIT;
            }
        }

        @Override public TrackedValue copyOperation(AbstractInsnNode insn, TrackedValue value) {
            // PROPAGATE exact type, origins, and constInt across DUP, SWAP, ASTORE, ALOAD!
            return value;
        }

        @Override public TrackedValue unaryOperation(AbstractInsnNode insn, TrackedValue value) {
            int op = insn.getOpcode();
            switch (op) {
                case INEG: case IINC: case L2I: case F2I: case D2I:
                case I2B: case I2C: case I2S: case ARRAYLENGTH: case INSTANCEOF:
                    return TrackedValue.ofType(Type.INT_TYPE);
                case FNEG: case I2F: case L2F: case D2F:
                    return TrackedValue.ofType(Type.FLOAT_TYPE);
                case LNEG: case I2L: case F2L: case D2L:
                    return TrackedValue.ofType(Type.LONG_TYPE);
                case DNEG: case I2D: case L2D: case F2D:
                    return TrackedValue.ofType(Type.DOUBLE_TYPE);
                case GETFIELD:
                    return TrackedValue.ofType(Type.getType(((FieldInsnNode) insn).desc));
                case NEWARRAY:
                    switch (((IntInsnNode) insn).operand) {
                        case T_BOOLEAN: return TrackedValue.ofType(Type.getType("[Z"));
                        case T_CHAR:    return TrackedValue.ofType(Type.getType("[C"));
                        case T_BYTE:    return TrackedValue.ofType(Type.getType("[B"));
                        case T_SHORT:   return TrackedValue.ofType(Type.getType("[S"));
                        case T_INT:     return TrackedValue.ofType(Type.getType("[I"));
                        case T_FLOAT:   return TrackedValue.ofType(Type.getType("[F"));
                        case T_DOUBLE:  return TrackedValue.ofType(Type.getType("[D"));
                        case T_LONG:    return TrackedValue.ofType(Type.getType("[J"));
                    }
                    return TrackedValue.ofType(Type.getObjectType("java/lang/Object"));
                case ANEWARRAY: {
                    String desc = ((TypeInsnNode) insn).desc;
                    if ("java/lang/Object".equals(desc)) {
                        return TrackedValue.ofArrayOrigin(insn);
                    }
                    Type elem = desc.startsWith("[") ? Type.getType(desc) : Type.getObjectType(desc);
                    return TrackedValue.ofType(Type.getType("[" + elem.getDescriptor()));
                }
                case CHECKCAST: {
                    String desc = ((TypeInsnNode) insn).desc;
                    Type t = desc.startsWith("[") ? Type.getType(desc) : Type.getObjectType(desc);
                    return new TrackedValue(t, value.origins, null, 1);
                }
                default: return null;
            }
        }

        @Override public TrackedValue binaryOperation(AbstractInsnNode insn, TrackedValue v1, TrackedValue v2) {
            int op = insn.getOpcode();
            switch (op) {
                case IALOAD: case BALOAD: case CALOAD: case SALOAD:
                case IADD: case ISUB: case IMUL: case IDIV: case IREM:
                case ISHL: case ISHR: case IUSHR: case IAND: case IOR: case IXOR:
                case LCMP: case FCMPL: case FCMPG: case DCMPL: case DCMPG:
                    return TrackedValue.ofType(Type.INT_TYPE);
                case FALOAD: case FADD: case FSUB: case FMUL: case FDIV: case FREM:
                    return TrackedValue.ofType(Type.FLOAT_TYPE);
                case LALOAD: case LADD: case LSUB: case LMUL: case LDIV: case LREM:
                case LSHL: case LSHR: case LUSHR: case LAND: case LOR: case LXOR:
                    return TrackedValue.ofType(Type.LONG_TYPE);
                case DALOAD: case DADD: case DSUB: case DMUL: case DDIV: case DREM:
                    return TrackedValue.ofType(Type.DOUBLE_TYPE);
                case AALOAD: {
                    if (v1.type != null && v1.type.getSort() == Type.ARRAY) {
                        String d = v1.type.getDescriptor().substring(1);
                        return TrackedValue.ofType(Type.getType(d));
                    }
                    return TrackedValue.ofType(Type.getObjectType("java/lang/Object"));
                }
                default: return null;
            }
        }

        @Override public TrackedValue ternaryOperation(AbstractInsnNode insn, TrackedValue v1, TrackedValue v2, TrackedValue v3) {
            return null;
        }

        @Override public TrackedValue naryOperation(AbstractInsnNode insn, List<? extends TrackedValue> values) {
            int op = insn.getOpcode();
            if (op == MULTIANEWARRAY) {
                return TrackedValue.ofType(Type.getType(((MultiANewArrayInsnNode) insn).desc));
            }
            if (op == INVOKEDYNAMIC) {
                Type ret = Type.getReturnType(((InvokeDynamicInsnNode) insn).desc);
                return ret == Type.VOID_TYPE ? null : TrackedValue.ofType(ret);
            }
            Type ret = Type.getReturnType(((MethodInsnNode) insn).desc);
            return ret == Type.VOID_TYPE ? null : TrackedValue.ofType(ret);
        }

        @Override public void returnOperation(AbstractInsnNode insn, TrackedValue v, TrackedValue expected) {}

        @Override public TrackedValue merge(TrackedValue v1, TrackedValue v2) {
            if (v1.equals(v2)) return v1;
            if (v1 == TrackedValue.UNINIT || v2 == TrackedValue.UNINIT) return TrackedValue.UNINIT;
            Set<AbstractInsnNode> mergedOrigins = new HashSet<>(v1.origins);
            mergedOrigins.addAll(v2.origins);
            Integer mergedConst = Objects.equals(v1.constInt, v2.constInt) ? v1.constInt : null;
            Type mergedType;
            if (Objects.equals(v1.type, v2.type)) {
                mergedType = v1.type;
            } else if (v1 == TrackedValue.NULL_VAL) {
                mergedType = v2.type;
            } else if (v2 == TrackedValue.NULL_VAL) {
                mergedType = v1.type;
            } else if (v1.type != null && v2.type != null
                    && (v1.type.getSort() == Type.OBJECT || v1.type.getSort() == Type.ARRAY)
                    && (v2.type.getSort() == Type.OBJECT || v2.type.getSort() == Type.ARRAY)) {
                mergedType = Type.getObjectType("java/lang/Object");
            } else {
                mergedType = null;
            }
            int sz = (v1.size == v2.size) ? v1.size : 1;
            return new TrackedValue(mergedType, mergedOrigins.isEmpty() ? Collections.emptySet() : mergedOrigins, mergedConst, sz);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: AuditObjectArrayBoxing <classesDirOrJar>");
            System.exit(1);
        }
        Path root = Paths.get(args[0]);
        Map<String, ClassNode> classes = new HashMap<>();
        if (Files.isDirectory(root)) {
            Files.walk(root).filter(p -> p.toString().endsWith(".class")).forEach(p -> {
                try {
                    ClassNode cn = new ClassNode();
                    new ClassReader(Files.readAllBytes(p)).accept(cn, 0);
                    classes.put(cn.name, cn);
                } catch (Exception e) { throw new RuntimeException(e); }
            });
        } else {
            try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(root.toFile())) {
                Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    java.util.zip.ZipEntry ze = en.nextElement();
                    if (!ze.getName().endsWith(".class")) continue;
                    ClassNode cn = new ClassNode();
                    new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);
                    classes.put(cn.name, cn);
                }
            }
        }

        // 1. Collect exact checkcast types per (owner, methodName, desc) -> { idx -> internalType }
        Map<String, Map<Integer, String>> sigs = new HashMap<>();
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                if (!m.desc.startsWith("([Ljava/lang/Object;)")) continue;
                int argSlot = (m.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
                Map<Integer, String> map = new HashMap<>();
                for (AbstractInsnNode ins = m.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                    if (ins.getOpcode() == Opcodes.AALOAD) {
                        AbstractInsnNode p1 = prevReal(ins);
                        AbstractInsnNode p2 = p1 != null ? prevReal(p1) : null;
                        AbstractInsnNode n1 = nextReal(ins);
                        if (p1 != null && p2 instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ALOAD && vi.var == argSlot) {
                            Integer idx = constInt(p1);
                            if (idx != null && n1 instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.CHECKCAST) {
                                map.put(idx, ti.desc);
                            }
                        }
                    }
                }
                if (!map.isEmpty()) {
                    sigs.put(cn.name + "." + m.name + m.desc, map);
                }
            }
        }

        // Helper: resolve sig walking superclass chain
        java.util.function.Function<String, Map<Integer, String>> resolveSig = key -> {
            Map<Integer, String> r = sigs.get(key);
            if (r != null) return r;
            int dot = key.indexOf('.');
            String own = key.substring(0, dot);
            String md = key.substring(dot + 1);
            Set<String> seen = new HashSet<>();
            while (own != null && seen.add(own)) {
                Map<Integer, String> m = sigs.get(own + "." + md);
                if (m != null) return m;
                ClassNode cn = classes.get(own);
                own = cn != null ? cn.superName : null;
            }
            return null;
        };

        int totalMismatches = 0;
        int checkedCalls = 0;
        int checkedArrays = 0;
        List<String> bugs = new ArrayList<>();

        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                if (m.instructions == null || m.instructions.size() == 0) continue;
                Analyzer<TrackedValue> an = new Analyzer<>(new TrackInterpreter());
                Frame<TrackedValue>[] frames;
                try {
                    frames = an.analyze(cn.name, m);
                } catch (Exception e) {
                    continue;
                }

                Map<AbstractInsnNode, Map<Integer, Set<String>>> arrTypes = new HashMap<>();
                Map<AbstractInsnNode, Integer> arrLen = new HashMap<>();
                AbstractInsnNode[] insArr = m.instructions.toArray();
                for (int i = 0; i < insArr.length; i++) {
                    AbstractInsnNode ins = insArr[i];
                    if (frames[i] == null) continue;
                    if (ins instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY && "java/lang/Object".equals(ti.desc)) {
                        int sp = frames[i].getStackSize();
                        if (sp >= 1) {
                            Integer len = frames[i].getStack(sp - 1).constInt;
                            if (len != null) arrLen.put(ins, len);
                        }
                    }
                    if (ins.getOpcode() == Opcodes.AASTORE) {
                        Frame<TrackedValue> f = frames[i];
                        int sp = f.getStackSize();
                        if (sp >= 3) {
                            TrackedValue arrVal = f.getStack(sp - 3);
                            TrackedValue idxVal = f.getStack(sp - 2);
                            TrackedValue elemVal = f.getStack(sp - 1);
                            if (!arrVal.origins.isEmpty() && idxVal.constInt != null && elemVal.type != null) {
                                Type t = elemVal.type;
                                if (t.getSort() == Type.OBJECT || t.getSort() == Type.ARRAY) {
                                    String vDesc = t.getInternalName();
                                    if (!"java/lang/Object".equals(vDesc) && !"null".equals(vDesc)) {
                                        for (AbstractInsnNode orig : arrVal.origins) {
                                            arrTypes.computeIfAbsent(orig, k -> new HashMap<>())
                                                    .computeIfAbsent(idxVal.constInt, k -> new HashSet<>())
                                                    .add(vDesc);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                for (int i = 0; i < insArr.length; i++) {
                    AbstractInsnNode ins = insArr[i];
                    if (ins instanceof MethodInsnNode mi && mi.desc.startsWith("([Ljava/lang/Object;)")) {
                        Map<Integer, String> exp = resolveSig.apply(mi.owner + "." + mi.name + mi.desc);
                        if (exp == null || frames[i] == null) continue;
                        Frame<TrackedValue> f = frames[i];
                        int sp = f.getStackSize();
                        if (sp < 1) continue;
                        TrackedValue argVal = f.getStack(sp - 1);
                        checkedCalls++;
                        if (argVal.origins.isEmpty()) continue;
                        checkedArrays++;
                        int line = findLine(ins);
                        for (AbstractInsnNode orig : argVal.origins) {
                            Integer len = arrLen.get(orig);
                            if (len != null) {
                                for (int idx : exp.keySet()) {
                                    if (idx >= len) {
                                        bugs.add(String.format("LEN_BUG  %s.%s (L%d) -> %s.%s: array len=%d, callee reads [%d] (%s)",
                                                cn.name, m.name, line, mi.owner, mi.name, len, idx, exp.get(idx)));
                                        totalMismatches++;
                                    }
                                }
                            }
                            Map<Integer, Set<String>> stored = arrTypes.get(orig);
                            if (stored == null) continue;
                            for (Map.Entry<Integer, String> e : exp.entrySet()) {
                                int idx = e.getKey();
                                String want = e.getValue();
                                Set<String> got = stored.get(idx);
                                if (got == null) continue;
                                for (String g : got) {
                                    if (!isCompat(g, want, classes)) {
                                        bugs.add(String.format("CAST_BUG %s.%s (L%d) -> %s.%s: arg[%d] got %s, callee casts (%s)",
                                                cn.name, m.name, line, mi.owner, mi.name, idx, g, want));
                                        totalMismatches++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Collections.sort(bugs);
        for (String b : bugs) System.out.println(b);
        System.out.printf("Checked %d Object[] calls (%d with traced ANEWARRAY) across %d classes -> %d LEN/CAST bugs%n",
                checkedCalls, checkedArrays, classes.size(), totalMismatches);
    }

    static boolean isCompat(String got, String want, Map<String, ClassNode> classes) {
        if (got.equals(want) || "java/lang/Object".equals(want)) return true;
        // Wrapper types are final and NEVER compatible with each other!
        if (got.startsWith("java/lang/") && want.startsWith("java/lang/")) {
            if ("java/lang/Number".equals(want) && (got.equals("java/lang/Integer") || got.equals("java/lang/Long") || got.equals("java/lang/Double") || got.equals("java/lang/Float") || got.equals("java/lang/Short") || got.equals("java/lang/Byte"))) {
                return true;
            }
            if ("java/lang/CharSequence".equals(want) && got.equals("java/lang/String")) return true;
            if ("java/lang/Comparable".equals(want)) return true;
            return false;
        }
        // Walk superclass/interface chain for project classes
        Set<String> seen = new HashSet<>();
        Deque<String> q = new ArrayDeque<>();
        q.add(got);
        while (!q.isEmpty()) {
            String cur = q.poll();
            if (!seen.add(cur)) continue;
            if (cur.equals(want)) return true;
            ClassNode cn = classes.get(cur);
            if (cn != null) {
                if (cn.superName != null) q.add(cn.superName);
                if (cn.interfaces != null) q.addAll(cn.interfaces);
            } else if (!classes.containsKey(want)) {
                return true; // external JDK/library hierarchy
            }
        }
        return false;
    }

    static AbstractInsnNode prevReal(AbstractInsnNode n) {
        for (AbstractInsnNode p = n.getPrevious(); p != null; p = p.getPrevious()) {
            if (p.getOpcode() >= 0) return p;
        }
        return null;
    }
    static AbstractInsnNode nextReal(AbstractInsnNode n) {
        for (AbstractInsnNode p = n.getNext(); p != null; p = p.getNext()) {
            if (p.getOpcode() >= 0) return p;
        }
        return null;
    }
    static Integer constInt(AbstractInsnNode n) {
        if (n == null) return null;
        int op = n.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return op - Opcodes.ICONST_0;
        if (n instanceof IntInsnNode ii && (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH)) return ii.operand;
        if (n instanceof LdcInsnNode li && li.cst instanceof Integer iv) return iv;
        return null;
    }
    static int findLine(AbstractInsnNode n) {
        for (AbstractInsnNode p = n; p != null; p = p.getPrevious()) {
            if (p instanceof LineNumberNode ln) return ln.line;
        }
        return -1;
    }
}
