import org.objectweb.asm.*;
import org.objectweb.asm.signature.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/**
 * Pure static ZKM Control-Flow & Opaque-Predicate Cleaner.
 *   1. Strips ALL fake ZKM identity catch blocks (`catch (Ex e) { throw a(e); }`) across EVERY class.
 *   2. Statically identifies & verifies ZKM class-level dummy opaque predicate fields/getters/setters
 *      (boolean, int, array/Object reference) via `<clinit>` self-init analysis + sound write-site verification.
 *   3. Folds all proven-constant opaque predicate branches (`IFEQ/IFNE/IFNULL/IFNONNULL`), prunes dead
 *      irreducible edges & opaque togglers, removes dead locals/helpers, and strips junk ZKM LocalVariableTables.
 *   4. Recomputes valid StackMapTable frames and statically verifies every class with ASM BasicVerifier.
 *   5. Includes subcommands for targeted post-passes:
 *        - `clean-clinit-nopad <inJar> <outJar> <libsJar>` (leftover `<clinit>` DES/CBC/NoPadding blocks)
 *        - `clean-dead-catches <inJar> <outDir> <class...>` (remaining fake catches + lambda handle repair)
 *        - `fold-opaque <inJar> <outDir> <class...>` (missed custom-array opaque predicate getters)
 */
public class ZkmFlowCleaner {

    enum PredKind { INT_CONST, NULL_REF, NONNULL_REF }

    static final class OpaqueGetterInfo {
        final String owner;
        final String fieldName;
        final String fieldDesc;
        final PredKind kind;
        final int intVal; // valid if kind == INT_CONST
        OpaqueGetterInfo(String owner, String fieldName, String fieldDesc, PredKind kind, int intVal) {
            this.owner = owner; this.fieldName = fieldName; this.fieldDesc = fieldDesc;
            this.kind = kind; this.intVal = intVal;
        }
    }

    static final class OpaqueClassSpec {
        final String owner;
        final String fieldName;
        final String fieldDesc;
        final String getterName, getterDesc;
        final String setterName, setterDesc;
        final String negGetterName, negGetterDesc; // optional derived getter
        final PredKind initKind;
        final int initIntVal;
        final int negIntVal; // for derived getter
        OpaqueClassSpec(String owner, String fieldName, String fieldDesc,
                String getterName, String getterDesc, String setterName, String setterDesc,
                String negGetterName, String negGetterDesc, PredKind initKind, int initIntVal, int negIntVal) {
            this.owner = owner; this.fieldName = fieldName; this.fieldDesc = fieldDesc;
            this.getterName = getterName; this.getterDesc = getterDesc;
            this.setterName = setterName; this.setterDesc = setterDesc;
            this.negGetterName = negGetterName; this.negGetterDesc = negGetterDesc;
            this.initKind = initKind; this.initIntVal = initIntVal; this.negIntVal = negIntVal;
        }
    }

    // ---- Lightweight abstract value for opaque predicate propagation ----
    static final class OpVal implements Value {
        static final OpVal UNINIT = new OpVal(1, Kind.UNINIT, 0);
        static final OpVal TOP1 = new OpVal(1, Kind.TOP, 0);
        static final OpVal TOP2 = new OpVal(2, Kind.TOP, 0);
        static final OpVal NULL_REF = new OpVal(1, Kind.NULL_REF, 0);
        static final OpVal NONNULL_REF = new OpVal(1, Kind.NONNULL_REF, 0);

        enum Kind { UNINIT, TOP, OPAQUE_INT, NULL_REF, NONNULL_REF }
        final int size;
        final Kind kind;
        final int intVal;

        OpVal(int size, Kind kind, int intVal) { this.size = size; this.kind = kind; this.intVal = intVal; }
        static OpVal opaqueInt(int v) { return new OpVal(1, Kind.OPAQUE_INT, v); }
        static OpVal top(int sz) { return sz == 2 ? TOP2 : TOP1; }
        @Override public int getSize() { return size; }
        @Override public boolean equals(Object o) {
            return o instanceof OpVal v && size == v.size && kind == v.kind && intVal == v.intVal;
        }
        @Override public int hashCode() { return Objects.hash(size, kind, intVal); }
    }

    static final class OpaqueInterpreter extends Interpreter<OpVal> {
        final Map<String, OpaqueGetterInfo> getters;
        final Map<String, OpaqueGetterInfo> directFields;
        final boolean trackLiterals;

        OpaqueInterpreter(Map<String, OpaqueGetterInfo> getters, Map<String, OpaqueGetterInfo> directFields) {
            this(getters, directFields, false);
        }

        OpaqueInterpreter(Map<String, OpaqueGetterInfo> getters, Map<String, OpaqueGetterInfo> directFields, boolean trackLiterals) {
            super(Opcodes.ASM9);
            this.getters = getters;
            this.directFields = directFields;
            this.trackLiterals = trackLiterals;
        }

        @Override public OpVal newValue(Type type) {
            if (type == null) return OpVal.UNINIT;
            if (type == Type.VOID_TYPE) return null;
            return OpVal.top(type.getSize());
        }

        @Override public OpVal newOperation(AbstractInsnNode insn) {
            int op = insn.getOpcode();
            if (trackLiterals) {
                if (op == Opcodes.ACONST_NULL) return OpVal.NULL_REF;
                if (op == Opcodes.NEW) return OpVal.NONNULL_REF;
                Integer iv = ZkmLongKeyEngine.getIntConst(insn);
                if (iv != null) return OpVal.opaqueInt(iv);
            }
            if (op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1 || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1) return OpVal.TOP2;
            if (op == Opcodes.LDC) {
                Object c = ((LdcInsnNode) insn).cst;
                if (trackLiterals && (c instanceof String || c instanceof Type)) return OpVal.NONNULL_REF;
                return (c instanceof Long || c instanceof Double) ? OpVal.TOP2 : OpVal.TOP1;
            }
            if (op == Opcodes.GETSTATIC) {
                FieldInsnNode fi = (FieldInsnNode) insn;
                OpaqueGetterInfo info = directFields.get(fi.owner + "." + fi.name + ":" + fi.desc);
                if (info != null) {
                    return switch (info.kind) {
                        case INT_CONST -> OpVal.opaqueInt(info.intVal);
                        case NULL_REF -> OpVal.NULL_REF;
                        case NONNULL_REF -> OpVal.NONNULL_REF;
                    };
                }
                return newValue(Type.getType(fi.desc));
            }
            return OpVal.TOP1;
        }

        @Override public OpVal copyOperation(AbstractInsnNode insn, OpVal value) { return value; }

        @Override public OpVal unaryOperation(AbstractInsnNode insn, OpVal value) {
            int op = insn.getOpcode();
            if (trackLiterals && (op == Opcodes.NEWARRAY || op == Opcodes.ANEWARRAY)) return OpVal.NONNULL_REF;
            return switch (op) {
                case Opcodes.I2L, Opcodes.I2D, Opcodes.F2L, Opcodes.F2D, Opcodes.L2D, Opcodes.D2L -> OpVal.TOP2;
                case Opcodes.LNEG, Opcodes.DNEG -> OpVal.TOP2;
                case Opcodes.GETFIELD -> newValue(Type.getType(((FieldInsnNode) insn).desc));
                case Opcodes.IFEQ, Opcodes.IFNE, Opcodes.IFLT, Opcodes.IFGE, Opcodes.IFGT, Opcodes.IFLE,
                     Opcodes.IFNULL, Opcodes.IFNONNULL, Opcodes.TABLESWITCH, Opcodes.LOOKUPSWITCH,
                     Opcodes.IRETURN, Opcodes.LRETURN, Opcodes.FRETURN, Opcodes.DRETURN, Opcodes.ARETURN,
                     Opcodes.PUTSTATIC, Opcodes.ATHROW, Opcodes.MONITORENTER, Opcodes.MONITOREXIT -> null;
                case Opcodes.IINC -> value.kind == OpVal.Kind.OPAQUE_INT
                        ? OpVal.opaqueInt(value.intVal + ((IincInsnNode) insn).incr) : OpVal.TOP1;
                case Opcodes.CHECKCAST -> value; // preserve NULL_REF / NONNULL_REF across CHECKCAST!
                default -> OpVal.TOP1;
            };
        }

        @Override public OpVal binaryOperation(AbstractInsnNode insn, OpVal v1, OpVal v2) {
            return switch (insn.getOpcode()) {
                case Opcodes.LALOAD, Opcodes.DALOAD, Opcodes.LADD, Opcodes.LSUB, Opcodes.LMUL, Opcodes.LDIV, Opcodes.LREM,
                     Opcodes.LSHL, Opcodes.LSHR, Opcodes.LUSHR, Opcodes.LAND, Opcodes.LOR, Opcodes.LXOR,
                     Opcodes.DADD, Opcodes.DSUB, Opcodes.DMUL, Opcodes.DDIV, Opcodes.DREM -> OpVal.TOP2;
                case Opcodes.IALOAD, Opcodes.FALOAD, Opcodes.AALOAD, Opcodes.BALOAD, Opcodes.CALOAD, Opcodes.SALOAD,
                     Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IDIV, Opcodes.IREM,
                     Opcodes.ISHL, Opcodes.ISHR, Opcodes.IUSHR, Opcodes.IAND, Opcodes.IOR, Opcodes.IXOR,
                     Opcodes.FADD, Opcodes.FSUB, Opcodes.FMUL, Opcodes.FDIV, Opcodes.FREM,
                     Opcodes.LCMP, Opcodes.FCMPL, Opcodes.FCMPG, Opcodes.DCMPL, Opcodes.DCMPG -> OpVal.TOP1;
                default -> null;
            };
        }

        @Override public OpVal ternaryOperation(AbstractInsnNode insn, OpVal v1, OpVal v2, OpVal v3) { return null; }

        @Override public OpVal naryOperation(AbstractInsnNode insn, List<? extends OpVal> values) {
            if (insn instanceof MethodInsnNode mi) {
                if (mi.getOpcode() == Opcodes.INVOKESTATIC) {
                    OpaqueGetterInfo info = getters.get(mi.owner + "." + mi.name + mi.desc);
                    if (info != null) {
                        return switch (info.kind) {
                            case INT_CONST -> OpVal.opaqueInt(info.intVal);
                            case NULL_REF -> OpVal.NULL_REF;
                            case NONNULL_REF -> OpVal.NONNULL_REF;
                        };
                    }
                }
                return newValue(Type.getReturnType(mi.desc));
            }
            if (insn instanceof InvokeDynamicInsnNode indy) return newValue(Type.getReturnType(indy.desc));
            return OpVal.TOP1;
        }

        @Override public void returnOperation(AbstractInsnNode insn, OpVal value, OpVal expected) {}

        @Override public OpVal merge(OpVal v1, OpVal v2) {
            if (v1.equals(v2)) return v1;
            if (v1 == OpVal.UNINIT) return v2;
            if (v2 == OpVal.UNINIT) return v1;
            return OpVal.top(Math.max(v1.size, v2.size));
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 1) {
            String cmd = args[0];
            String[] rest = Arrays.copyOfRange(args, 1, args.length);
            switch (cmd) {
                case "clean-clinit-nopad" -> { cleanClinitDesNoPad(rest); return; }
                case "clean-dead-catches" -> { cleanDeadCatches(rest); return; }
                case "fold-opaque" -> { foldOpaqueAndClean(rest); return; }
            }
        }
        if (args.length < 2) {
            System.err.println("Usage:");
            System.err.println("  ZkmFlowCleaner <inJar> <outJar> [libsJar]");
            System.err.println("  ZkmFlowCleaner clean-clinit-nopad <inJar> <outJar> <libsJar>");
            System.err.println("  ZkmFlowCleaner clean-dead-catches <inJar> <outDir> <class...>");
            System.err.println("  ZkmFlowCleaner fold-opaque <inJar> <outDir> <class...>");
            System.exit(1);
        }
        String inJar = args[0];
        String outJar = args[1];
        String libsJar = args.length > 2 ? args[2] : null;
        long t0 = System.currentTimeMillis();

        Map<String, String> libSupers = new HashMap<>();
        Set<String> libInterfaces = new HashSet<>();
        if (libsJar != null && new File(libsJar).exists()) {
            try (ZipFile lzf = new ZipFile(libsJar)) {
                Enumeration<? extends ZipEntry> en = lzf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (!ze.getName().endsWith(".class")) continue;
                    ClassReader cr = new ClassReader(lzf.getInputStream(ze).readAllBytes());
                    libSupers.put(cr.getClassName(), cr.getSuperName());
                    if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) libInterfaces.add(cr.getClassName());
                }
            }
        }

        Map<String, ClassNode> classes = new LinkedHashMap<>();
        Map<String, byte[]> rawBytes = new LinkedHashMap<>();
        Set<String> skipClasses = new HashSet<>();
        try (ZipFile zf = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                byte[] b = zf.getInputStream(ze).readAllBytes();
                ClassNode cn = new ClassNode();
                new ClassReader(b).accept(cn, 0);
                classes.put(cn.name, cn);
                rawBytes.put(cn.name, b);
                if (cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader"))) {
                    skipClasses.add(cn.name);
                }
            }
        }

        foldOpaquePredicatesInMemory(classes, skipClasses);
        finalizeForDecompile(classes, skipClasses);

        int written = 0, verifyOk = 0, verifyErr = 0, fallbackMaxs = 0;
        List<String> errs = new ArrayList<>();
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outJar))) {
            for (ClassNode cn : classes.values()) {
                if (skipClasses.contains(cn.name)) {
                    zos.putNextEntry(new ZipEntry(cn.name + ".class"));
                    zos.write(rawBytes.get(cn.name));
                    zos.closeEntry();
                    written++;
                    continue;
                }
                ZkmRewriter.sanitizeMethodMeta(cn);
                byte[] bytes;
                try {
                    ZkmRewriter.StaticClassWriter cw = new ZkmRewriter.StaticClassWriter(classes, libSupers, libInterfaces);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                } catch (Throwable t) {
                    fallbackMaxs++;
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                }
                try {
                    ClassNode chk = new ClassNode();
                    new ClassReader(bytes).accept(chk, 0);
                    for (MethodNode m : chk.methods) {
                        if (m.instructions.size() == 0) continue;
                        new Analyzer<>(new BasicVerifier()).analyze(chk.name, m);
                    }
                    verifyOk++;
                } catch (Throwable vt) {
                    verifyErr++;
                    if (errs.size() < 20) errs.add(cn.name + ": " + vt.getMessage());
                }
                zos.putNextEntry(new ZipEntry(cn.name + ".class"));
                zos.write(bytes);
                zos.closeEntry();
                written++;
            }
        }
        System.out.println("=== FLOW CLEANER DONE (" + (System.currentTimeMillis() - t0) + "ms) ===");
        System.out.println("  Written=" + written + ", verifyOk=" + verifyOk + ", verifyErr=" + verifyErr + ", fallbackMaxs=" + fallbackMaxs);
        for (String e : errs) System.out.println("  ERR: " + e);
    }

    /** Steps 1-4 in memory: fake catches, unsigned char jumps, and ZKM class-level opaque predicate folding & stripping. */
    public static void foldOpaquePredicatesInMemory(Map<String, ClassNode> classes, Set<String> skipClasses) {
        // Step 1: Peephole cleanup + strip ALL fake ZKM catch blocks + clean inline 7-key XOR <clinit> strings + fold unsigned char<0 jumps!
        int fakeCatchesRemoved = 0, fakeHelpersRemoved = 0, inlineXorCleaned = 0, charJumpsFolded = 0;
        for (ClassNode cn : classes.values()) {
            if (skipClasses.contains(cn.name)) continue;
            for (MethodNode m : cn.methods) {
                if (m.name.equals("<clinit>") && m.instructions.size() > 25) {
                    inlineXorCleaned += cleanInlineXor7Clinit(cn.name, m);
                }
            }
            for (MethodNode m : cn.methods) {
                if (m.instructions.size() > 0) {
                    charJumpsFolded += foldUnsignedCharParamJumps(cn.name, m);
                }
            }
            Set<MethodNode> fakeHelpers = new HashSet<>();
            Set<String> fakeKeys = new HashSet<>();
            for (MethodNode m : cn.methods) {
                if (ZkmRewriter.isFakeCatchHelper(m)) {
                    fakeHelpers.add(m);
                    fakeKeys.add(m.name + m.desc);
                }
            }
            if (fakeHelpers.isEmpty()) continue;
            for (MethodNode m : cn.methods) {
                if (fakeHelpers.contains(m) || m.instructions.size() == 0) continue;
                ZkmRewriter.peepholePopCleanup(m, Map.of());
                ZkmRewriter.Stats tmp = new ZkmRewriter.Stats();
                ZkmRewriter.stripFakeCatchBlocks(cn.name, m, fakeKeys, null, tmp);
                fakeCatchesRemoved += tmp.fakeCatchesRemoved;
                if (tmp.fakeCatchesRemoved > 0) {
                    ZkmRewriter.removeUnreachable(cn.name, m);
                    ZkmRewriter.peepholePopCleanup(m, Map.of());
                }
            }
            for (MethodNode fh : fakeHelpers) {
                if (!ZkmRewriter.isMethodReferencedInClass(cn, fh.name, fh.desc, Set.of(fh))) {
                    cn.methods.remove(fh);
                    fakeHelpersRemoved++;
                }
            }
        }
        System.out.println("  [Flow] Step 1: Fake catches=" + fakeCatchesRemoved + ", fakeHelpers=" + fakeHelpersRemoved
                + ", inlineXor7=" + inlineXorCleaned + ", charJumps=" + charJumpsFolded);

        // Step 2: Detect ALL candidate ZKM class-level dummy opaque predicates (multi-field per class supported!)
        List<OpaqueClassSpec> candidates = new ArrayList<>();
        Map<String, OpaqueClassSpec> setterToSpec = new HashMap<>();
        for (ClassNode cn : classes.values()) {
            if (skipClasses.contains(cn.name)) continue;
            List<OpaqueClassSpec> specs = detectOpaquePredicateSpecs(cn);
            for (OpaqueClassSpec spec : specs) {
                candidates.add(spec);
                setterToSpec.put(spec.owner + "." + spec.setterName + spec.setterDesc, spec);
            }
        }
        // Soundness filter: check EVERY call site of each candidate's setter outside its own <clinit>.
        Set<String> disqualified = new HashSet<>();
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                if (m.instructions.size() == 0) continue;
                List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
                for (int i = 0; i < ri.size(); i++) {
                    if (ri.get(i) instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC) {
                        String key = mi.owner + "." + mi.name + mi.desc;
                        OpaqueClassSpec spec = setterToSpec.get(key);
                        if (spec == null) continue;
                        if (cn.name.equals(spec.owner) && m.name.equals("<clinit>")) continue;
                        boolean guarded = false;
                        for (int j = Math.max(0, i - 12); j < i; j++) {
                            int op = ri.get(j).getOpcode();
                            if (op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL
                                    || op == Opcodes.IFLT || op == Opcodes.IFLE || op == Opcodes.IFGT || op == Opcodes.IFGE) {
                                guarded = true;
                                break;
                            }
                        }
                        if (!guarded) disqualified.add(spec.owner + "." + spec.fieldName);
                    }
                }
            }
        }

        Map<String, OpaqueGetterInfo> opaqueGetters = new HashMap<>();
        Map<String, OpaqueGetterInfo> opaqueDirectFields = new HashMap<>();
        List<OpaqueClassSpec> verifiedSpecs = new ArrayList<>();
        for (OpaqueClassSpec sp : candidates) {
            if (disqualified.contains(sp.owner + "." + sp.fieldName)) continue;
            verifiedSpecs.add(sp);
            OpaqueGetterInfo gInfo = new OpaqueGetterInfo(sp.owner, sp.fieldName, sp.fieldDesc, sp.initKind, sp.initIntVal);
            opaqueGetters.put(sp.owner + "." + sp.getterName + sp.getterDesc, gInfo);
            opaqueDirectFields.put(sp.owner + "." + sp.fieldName + ":" + sp.fieldDesc, gInfo);
            if (sp.negGetterName != null) {
                OpaqueGetterInfo ngInfo = new OpaqueGetterInfo(sp.owner, sp.fieldName, sp.fieldDesc, PredKind.INT_CONST, sp.negIntVal);
                opaqueGetters.put(sp.owner + "." + sp.negGetterName + sp.negGetterDesc, ngInfo);
            }
        }
        System.out.println("  [Flow] Step 2: Opaque predicates detected=" + candidates.size() + ", verified=" + verifiedSpecs.size()
                + " (disqualified=" + disqualified.size() + ", getters=" + opaqueGetters.size() + ")");

        // Load optional verified external/JNIC opaque predicates (-DextraOpaques=path)
        String extraOpaquesPath = System.getProperty("extraOpaques");
        if (extraOpaquesPath != null && new File(extraOpaquesPath).exists()) {
            int extraLoaded = 0;
            try (BufferedReader br = new BufferedReader(new FileReader(extraOpaquesPath))) {
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] p = line.split("\t");
                    if (p.length < 12) continue;
                    String owner = p[0], fName = p[1], fDesc = p[2];
                    String gName = p[3], gDesc = p[4], sName = p[5], sDesc = p[6];
                    String ngName = p[7].equals("-") ? null : p[7];
                    String ngDesc = p[8].equals("-") ? null : p[8];
                    PredKind kind = PredKind.valueOf(p[9]);
                    int iVal = Integer.parseInt(p[10]);
                    int ngVal = Integer.parseInt(p[11]);
                    OpaqueGetterInfo gInfo = new OpaqueGetterInfo(owner, fName, fDesc, kind, iVal);
                    opaqueGetters.put(owner + "." + gName + gDesc, gInfo);
                    opaqueDirectFields.put(owner + "." + fName + ":" + fDesc, gInfo);
                    if (ngName != null) {
                        opaqueGetters.put(owner + "." + ngName + ngDesc,
                                new OpaqueGetterInfo(owner, fName, fDesc, PredKind.INT_CONST, ngVal));
                    }
                    extraLoaded++;
                }
            } catch (Exception ex) {
                System.err.println("WARN: failed loading extraOpaques: " + ex);
            }
            System.out.println("  [Flow] Step 2b: Loaded " + extraLoaded + " external/JNIC opaque specs (total getters=" + opaqueGetters.size() + ")");
        }

        // Step 3: Fold opaque jumps & dead toggler blocks across EVERY non-skipped method!
        int opaqueJumpsFolded = 0, methodsCleaned = 0;
        Map<String, List<OpaqueClassSpec>> specsByOwner = new HashMap<>();
        for (OpaqueClassSpec sp : verifiedSpecs) specsByOwner.computeIfAbsent(sp.owner, k -> new ArrayList<>()).add(sp);

        for (ClassNode cn : classes.values()) {
            if (skipClasses.contains(cn.name)) continue;
            List<OpaqueClassSpec> ownSpecs = specsByOwner.getOrDefault(cn.name, List.of());
            for (MethodNode m : cn.methods) {
                if (m.instructions.size() == 0) continue;
                if (!ownSpecs.isEmpty() && isOpaqueHelperMethod(cn.name, m, ownSpecs)) continue;
                if (m.name.equals("<clinit>") && !ownSpecs.isEmpty()) continue;

                int folded = foldOpaqueJumpsInMethod(cn.name, m, opaqueGetters, opaqueDirectFields);
                if (folded > 0) {
                    opaqueJumpsFolded += folded;
                    methodsCleaned++;
                }
            }
        }
        System.out.println("  [Flow] Step 3: Opaque jumps folded=" + opaqueJumpsFolded + " across " + methodsCleaned + " methods");

        // Step 4: Clean opaque <clinit> self-inits & unused opaque helpers/fields!
        Set<String> usedMethods = new HashSet<>();
        Set<String> usedFields = new HashSet<>();
        for (ClassNode cn : classes.values()) {
            List<OpaqueClassSpec> ownSpecs = specsByOwner.getOrDefault(cn.name, List.of());
            for (MethodNode m : cn.methods) {
                if (!ownSpecs.isEmpty() && isOpaqueHelperMethod(cn.name, m, ownSpecs)) continue;
                if (m.name.equals("<clinit>") && !ownSpecs.isEmpty()) continue;
                for (AbstractInsnNode ins : m.instructions) {
                    if (ins instanceof MethodInsnNode mi) usedMethods.add(mi.owner + "." + mi.name + mi.desc);
                    else if (ins instanceof FieldInsnNode fi) usedFields.add(fi.owner + "." + fi.name + ":" + fi.desc);
                }
            }
        }
        int opaqueSpecsStripped = 0;
        for (OpaqueClassSpec sp : verifiedSpecs) {
            String gKey = sp.owner + "." + sp.getterName + sp.getterDesc;
            String sKey = sp.owner + "." + sp.setterName + sp.setterDesc;
            String ngKey = (sp.negGetterName != null) ? (sp.owner + "." + sp.negGetterName + sp.negGetterDesc) : null;
            String fKey = sp.owner + "." + sp.fieldName + ":" + sp.fieldDesc;
            if (!usedMethods.contains(gKey) && !usedMethods.contains(sKey)
                    && (ngKey == null || !usedMethods.contains(ngKey))
                    && !usedFields.contains(fKey)) {
                ClassNode cn = classes.get(sp.owner);
                MethodNode cl = cn.methods.stream().filter(m -> m.name.equals("<clinit>")).findFirst().orElse(null);
                if (cl != null) {
                    stripOpaqueClinitInit(cl, sp);
                    List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(cl.instructions);
                    if (ri.size() == 1 && ri.get(0).getOpcode() == Opcodes.RETURN) cn.methods.remove(cl);
                }
                cn.methods.removeIf(m -> (m.name.equals(sp.getterName) && m.desc.equals(sp.getterDesc))
                        || (m.name.equals(sp.setterName) && m.desc.equals(sp.setterDesc))
                        || (sp.negGetterName != null && m.name.equals(sp.negGetterName) && m.desc.equals(sp.negGetterDesc)));
                cn.fields.removeIf(f -> f.name.equals(sp.fieldName) && f.desc.equals(sp.fieldDesc));
                opaqueSpecsStripped++;
            }
        }
        System.out.println("  [Flow] Step 4: Stripped " + opaqueSpecsStripped + " / " + verifiedSpecs.size() + " unused opaque predicate suites");
    }

    /** Step 5 in memory: StringConcatFactory, enum InnerClasses, visibility widening, orphaned bridges, generic signatures & junk LVTs. */
    public static void finalizeForDecompile(Map<String, ClassNode> classes, Set<String> skipClasses) {
        Set<String> crossClassMethodRefs = new HashSet<>();
        Set<String> crossClassFieldRefs = new HashSet<>();
        Set<String> allDirectMethodCalls = new HashSet<>();
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode ins : m.instructions) {
                    if (ins instanceof MethodInsnNode mi) {
                        allDirectMethodCalls.add(mi.owner + "." + mi.name + mi.desc);
                        if (!mi.owner.equals(cn.name)) crossClassMethodRefs.add(mi.owner + "." + mi.name + mi.desc);
                    } else if (ins instanceof FieldInsnNode fi && !fi.owner.equals(cn.name)) {
                        crossClassFieldRefs.add(fi.owner + "." + fi.name + ":" + fi.desc);
                    }
                }
            }
        }

        int scDesugared = 0, enumInnersFixed = 0;
        for (ClassNode cn : classes.values()) {
            if (skipClasses.contains(cn.name)) continue;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode ins : m.instructions.toArray()) {
                    if (ins instanceof InvokeDynamicInsnNode indy
                            && indy.bsm != null
                            && indy.bsm.getOwner().equals("java/lang/invoke/StringConcatFactory")
                            && indy.bsm.getName().equals("makeConcatWithConstants")
                            && indy.bsmArgs != null && indy.bsmArgs.length == 1
                            && "\u0001".equals(indy.bsmArgs[0])) {
                        Type[] argsT = Type.getArgumentTypes(indy.desc);
                        if (argsT.length == 1) {
                            Type a0 = argsT[0];
                            String valOfDesc = switch (a0.getSort()) {
                                case Type.BOOLEAN -> "(Z)Ljava/lang/String;";
                                case Type.CHAR -> "(C)Ljava/lang/String;";
                                case Type.BYTE, Type.SHORT, Type.INT -> "(I)Ljava/lang/String;";
                                case Type.LONG -> "(J)Ljava/lang/String;";
                                case Type.FLOAT -> "(F)Ljava/lang/String;";
                                case Type.DOUBLE -> "(D)Ljava/lang/String;";
                                default -> "(Ljava/lang/Object;)Ljava/lang/String;";
                            };
                            m.instructions.set(indy, new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/String", "valueOf", valOfDesc, false));
                            scDesugared++;
                        }
                    }
                }
            }
            if ((cn.access & Opcodes.ACC_ENUM) != 0 && !"java/lang/Enum".equals(cn.superName)) {
                ClassNode sup = classes.get(cn.superName);
                if (sup != null) {
                    int acc = Opcodes.ACC_FINAL | Opcodes.ACC_STATIC | Opcodes.ACC_ENUM;
                    if (cn.innerClasses == null) cn.innerClasses = new ArrayList<>();
                    if (cn.innerClasses.stream().noneMatch(ic -> cn.name.equals(ic.name))) {
                        cn.innerClasses.add(new InnerClassNode(cn.name, null, null, acc));
                    }
                    if (sup.innerClasses == null) sup.innerClasses = new ArrayList<>();
                    if (sup.innerClasses.stream().noneMatch(ic -> cn.name.equals(ic.name))) {
                        sup.innerClasses.add(new InnerClassNode(cn.name, null, null, acc));
                    }
                    enumInnersFixed++;
                }
            }
            boolean isEnum = (cn.access & Opcodes.ACC_ENUM) != 0;
            if ((cn.access & Opcodes.ACC_PRIVATE) == 0) {
                cn.access = (cn.access & ~Opcodes.ACC_PROTECTED) | Opcodes.ACC_PUBLIC;
            }
            for (FieldNode f : cn.fields) {
                if ((f.access & Opcodes.ACC_PRIVATE) == 0
                        || crossClassFieldRefs.contains(cn.name + "." + f.name + ":" + f.desc)) {
                    f.access = (f.access & ~(Opcodes.ACC_PROTECTED | Opcodes.ACC_PRIVATE)) | Opcodes.ACC_PUBLIC;
                }
            }
            Set<String> nonBridgeMethodNames = new HashSet<>();
            for (MethodNode m : cn.methods) {
                if ((m.access & Opcodes.ACC_BRIDGE) == 0) nonBridgeMethodNames.add(m.name);
            }
            boolean unbridgedAny = false;
            for (MethodNode m : cn.methods) {
                if (m.name.equals("<clinit>")) continue;
                if (isEnum && m.name.equals("<init>")) continue;
                if ((m.access & Opcodes.ACC_PRIVATE) == 0
                        || crossClassMethodRefs.contains(cn.name + "." + m.name + m.desc)) {
                    m.access = (m.access & ~(Opcodes.ACC_PROTECTED | Opcodes.ACC_PRIVATE)) | Opcodes.ACC_PUBLIC;
                }
                if (m.name.startsWith("lambda$")) {
                    m.access |= Opcodes.ACC_SYNTHETIC;
                } else {
                    if ((m.access & Opcodes.ACC_SYNTHETIC) != 0 && (m.access & Opcodes.ACC_BRIDGE) == 0
                            && (allDirectMethodCalls.contains(cn.name + "." + m.name + m.desc)
                                || (isEnum && (m.access & Opcodes.ACC_STATIC) != 0 && m.desc.equals("()[L" + cn.name + ";")
                                    && !m.name.equals("values") && !m.name.equals("$values")))) {
                        m.access &= ~Opcodes.ACC_SYNTHETIC;
                    }
                    if ((m.access & Opcodes.ACC_BRIDGE) != 0 && !nonBridgeMethodNames.contains(m.name)) {
                        m.access &= ~(Opcodes.ACC_BRIDGE | Opcodes.ACC_SYNTHETIC);
                        m.signature = null;
                        unbridgedAny = true;
                    }
                }
            }
            if (unbridgedAny) cn.signature = null;
            if (cn.innerClasses != null) {
                for (InnerClassNode ic : cn.innerClasses) {
                    if (classes.containsKey(ic.name) && (ic.access & Opcodes.ACC_PRIVATE) == 0) {
                        ic.access = (ic.access & ~Opcodes.ACC_PROTECTED) | Opcodes.ACC_PUBLIC;
                    }
                }
            }
            Set<String> clsTypeVars = new HashSet<>();
            if (cn.signature != null) {
                Set<String> decl = new HashSet<>(), used = new HashSet<>();
                scanSignature(cn.signature, decl, used, false);
                if (!decl.containsAll(used)) cn.signature = null;
                else clsTypeVars.addAll(decl);
            }
            for (FieldNode f : cn.fields) {
                if (f.signature != null) {
                    Set<String> decl = new HashSet<>(), used = new HashSet<>();
                    scanSignature(f.signature, decl, used, true);
                    if (!clsTypeVars.containsAll(used)) f.signature = null;
                }
            }
            for (MethodNode m : cn.methods) {
                if (m.signature != null) {
                    Set<String> decl = new HashSet<>(), used = new HashSet<>();
                    scanSignature(m.signature, decl, used, false);
                    Set<String> inScope = new HashSet<>(clsTypeVars);
                    inScope.addAll(decl);
                    if (!inScope.containsAll(used)) m.signature = null;
                }
                if (m.localVariables != null && !m.localVariables.isEmpty()) {
                    boolean allJunk = m.localVariables.stream().allMatch(lv -> lv.name.length() <= 2);
                    if (allJunk) m.localVariables.clear();
                }
            }
        }
        System.out.println("  [Flow] Step 5: StringConcatFactory=" + scDesugared + ", enumInners=" + enumInnersFixed);
    }

    static int foldOpaqueJumpsInMethod(String owner, MethodNode mn,
            Map<String, OpaqueGetterInfo> getters, Map<String, OpaqueGetterInfo> directFields) {
        int totalFolded = 0;
        // Iterate up to 3 passes in case folding one jump exposes another
        for (int pass = 0; pass < 3; pass++) {
            Frame<OpVal>[] frames;
            try {
                frames = new Analyzer<>(new OpaqueInterpreter(getters, directFields)).analyze(owner, mn);
            } catch (AnalyzerException ex) {
                break;
            }
            AbstractInsnNode[] insns = mn.instructions.toArray();
            int passFolded = 0;
            for (int i = 0; i < insns.length; i++) {
                Frame<OpVal> f = frames[i];
                if (f == null || !(insns[i] instanceof JumpInsnNode ji)) continue;
                int op = ji.getOpcode();
                if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) {
                    OpVal v = f.getStack(f.getStackSize() - 1);
                    if (v.kind == OpVal.Kind.OPAQUE_INT) {
                        boolean taken = switch (op) {
                            case Opcodes.IFEQ -> v.intVal == 0;
                            case Opcodes.IFNE -> v.intVal != 0;
                            case Opcodes.IFLT -> v.intVal < 0;
                            case Opcodes.IFGE -> v.intVal >= 0;
                            case Opcodes.IFGT -> v.intVal > 0;
                            case Opcodes.IFLE -> v.intVal <= 0;
                            default -> false;
                        };
                        mn.instructions.insertBefore(ji, new InsnNode(Opcodes.POP));
                        if (taken) mn.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                        else mn.instructions.remove(ji);
                        passFolded++;
                    }
                } else if (op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
                    OpVal v = f.getStack(f.getStackSize() - 1);
                    if (v.kind == OpVal.Kind.NULL_REF || v.kind == OpVal.Kind.NONNULL_REF) {
                        boolean isNull = (v.kind == OpVal.Kind.NULL_REF);
                        boolean taken = (op == Opcodes.IFNULL) ? isNull : !isNull;
                        mn.instructions.insertBefore(ji, new InsnNode(Opcodes.POP));
                        if (taken) mn.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                        else mn.instructions.remove(ji);
                        passFolded++;
                    }
                }
            }
            if (passFolded == 0) break;
            totalFolded += passFolded;
            ZkmRewriter.removeUnreachable(owner, mn);
            // Replace dead opaque getter calls whose results are only stored into now-dead locals or popped!
            removeDeadOpaqueCalls(mn, getters);
            ZkmRewriter.removeDeadLocalStores(mn, Map.of());
            removeDeadOpaqueCalls(mn, getters);
            ZkmRewriter.peepholePopCleanup(mn, Map.of());
        }
        return totalFolded;
    }

    /** Remove `INVOKESTATIC opaqueGetter; POP` (safe because opaque getters are pure static reads). */
    static void removeDeadOpaqueCalls(MethodNode mn, Map<String, OpaqueGetterInfo> getters) {
        boolean changed = true;
        int guard = 0;
        while (changed && guard++ < 15) {
            changed = false;
            AbstractInsnNode cur = mn.instructions.getFirst();
            while (cur != null) {
                AbstractInsnNode nxt = cur.getNext();
                if (cur.getOpcode() == Opcodes.POP) {
                    AbstractInsnNode prev = ZkmRewriter.prevSameBlock(cur);
                    if (prev instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                            && getters.containsKey(mi.owner + "." + mi.name + mi.desc)) {
                        mn.instructions.remove(prev);
                        mn.instructions.remove(cur);
                        changed = true;
                    }
                }
                cur = nxt;
            }
            if (changed) ZkmRewriter.peepholePopCleanup(mn, Map.of());
        }
    }

    static List<OpaqueClassSpec> detectOpaquePredicateSpecs(ClassNode cn) {
        List<OpaqueClassSpec> found = new ArrayList<>();
        MethodNode cl = cn.methods.stream().filter(m -> m.name.equals("<clinit>")).findFirst().orElse(null);

        for (FieldNode fn : cn.fields) {
            if ((fn.access & Opcodes.ACC_STATIC) == 0) continue;
            if ((fn.access & (Opcodes.ACC_FINAL | Opcodes.ACC_VOLATILE)) != 0) continue;
            boolean isInt = fn.desc.equals("Z") || fn.desc.equals("I");
            boolean isRef = fn.desc.startsWith("[") || fn.desc.equals("Ljava/lang/String;");
            if (!isInt && !isRef) continue;
            // For non-private fields, only accept obfuscated/short names (never real MC fields like "debug"!)
            if ((fn.access & Opcodes.ACC_PRIVATE) == 0
                    && !fn.name.startsWith("4") && !fn.name.startsWith("AdvancedAntiSkid") && fn.name.length() > 2) continue;

            // Find exact 2-insn getter and 3-insn setter, and verify ZERO other direct field accesses to `fn`!
            MethodNode getter = null, setter = null;
            boolean otherDirectAccess = false;
            for (MethodNode m : cn.methods) {
                boolean touches = false;
                for (AbstractInsnNode ins : m.instructions) {
                    if (ins instanceof FieldInsnNode fi && fi.owner.equals(cn.name) && fi.name.equals(fn.name) && fi.desc.equals(fn.desc)) {
                        touches = true; break;
                    }
                }
                if (!touches) continue;
                List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
                if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.equals("()" + fn.desc) && ri.size() == 2
                        && ri.get(0).getOpcode() == Opcodes.GETSTATIC
                        && (ri.get(1).getOpcode() == Opcodes.IRETURN || ri.get(1).getOpcode() == Opcodes.ARETURN)) {
                    getter = m;
                } else if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.equals("(" + fn.desc + ")V") && ri.size() == 3
                        && (ri.get(0).getOpcode() == Opcodes.ILOAD || ri.get(0).getOpcode() == Opcodes.ALOAD)
                        && ((VarInsnNode) ri.get(0)).var == 0
                        && ri.get(1).getOpcode() == Opcodes.PUTSTATIC && ri.get(2).getOpcode() == Opcodes.RETURN) {
                    setter = m;
                } else {
                    otherDirectAccess = true;
                    break;
                }
            }
            if (otherDirectAccess || getter == null || setter == null) continue;

            // Find optional derived/negated getter `ng()` (e.g. `if (g() == 0) return 108/1; else return 0;`)
            MethodNode negGetter = null;
            int negWhenZero = 0, negWhenNonZero = 0;
            if (isInt) {
                for (MethodNode m : cn.methods) {
                    if (m == getter || (m.access & Opcodes.ACC_STATIC) == 0 || !m.desc.equals("()" + fn.desc)) continue;
                    List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
                    if (ri.size() >= 6 && ri.size() <= 9
                            && ri.get(0) instanceof MethodInsnNode mi && mi.owner.equals(cn.name) && mi.name.equals(getter.name) && mi.desc.equals(getter.desc)) {
                        int jmpIdx = -1;
                        for (int j = 1; j < ri.size() - 3; j++) {
                            if (ri.get(j).getOpcode() == Opcodes.IFNE || ri.get(j).getOpcode() == Opcodes.IFEQ) { jmpIdx = j; break; }
                        }
                        if (jmpIdx > 0 && jmpIdx + 4 < ri.size()) {
                            Integer c1 = ZkmLongKeyEngine.getIntConst(ri.get(jmpIdx + 1));
                            Integer c2 = ZkmLongKeyEngine.getIntConst(ri.get(jmpIdx + 3));
                            if (c1 != null && c2 != null && ri.get(jmpIdx + 2).getOpcode() == Opcodes.IRETURN && ri.get(jmpIdx + 4).getOpcode() == Opcodes.IRETURN) {
                                negGetter = m;
                                if (ri.get(jmpIdx).getOpcode() == Opcodes.IFNE) { negWhenZero = c1; negWhenNonZero = c2; }
                                else { negWhenZero = c2; negWhenNonZero = c1; }
                                break;
                            }
                        }
                    }
                }
            }

            OpaqueClassSpec spec = null;
            // Evaluate `<clinit>` self-init pattern (or direct `const -> setter` init in `<clinit>`)!
            if (cl != null) {
                List<AbstractInsnNode> cli = ZkmLongKeyEngine.realInsns(cl.instructions);
                for (int i = 0; i < cli.size() - 3; i++) {
                    if (!(cli.get(i) instanceof MethodInsnNode mi) || mi.getOpcode() != Opcodes.INVOKESTATIC || !mi.owner.equals(cn.name)) continue;
                    boolean calledGetter = mi.name.equals(getter.name) && mi.desc.equals(getter.desc);
                    boolean calledNeg = negGetter != null && mi.name.equals(negGetter.name) && mi.desc.equals(negGetter.desc);
                    if (!calledGetter && !calledNeg) continue;
                    if (!(cli.get(i + 1) instanceof JumpInsnNode ji)) continue;
                    int jop = ji.getOpcode();

                    int setIdx = -1;
                    for (int j = i + 2; j < Math.min(i + 7, cli.size()); j++) {
                        if (cli.get(j) instanceof MethodInsnNode sm && sm.getOpcode() == Opcodes.INVOKESTATIC
                                && sm.owner.equals(cn.name) && sm.name.equals(setter.name) && sm.desc.equals(setter.desc)) {
                            setIdx = j; break;
                        }
                    }
                    if (setIdx < 0) continue;

                    if (isInt) {
                        if (jop != Opcodes.IFEQ && jop != Opcodes.IFNE) continue;
                        int testedVal = calledGetter ? 0 : negWhenZero;
                        boolean skipBranch = (jop == Opcodes.IFEQ) ? (testedVal == 0) : (testedVal != 0);
                        Integer setVal = ZkmLongKeyEngine.getIntConst(cli.get(setIdx - 1));
                        if (setVal == null) continue;
                        int finalVal = skipBranch ? 0 : setVal;
                        int finalNegVal = (negGetter != null) ? (finalVal == 0 ? negWhenZero : negWhenNonZero) : 0;
                        spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                                getter.name, getter.desc, setter.name, setter.desc,
                                negGetter != null ? negGetter.name : null, negGetter != null ? negGetter.desc : null,
                                PredKind.INT_CONST, finalVal, finalNegVal);
                        break;
                    } else {
                        if (jop != Opcodes.IFNULL && jop != Opcodes.IFNONNULL) continue;
                        boolean skipBranch = (jop == Opcodes.IFNULL);
                        PredKind finalKind = skipBranch ? PredKind.NULL_REF : PredKind.NONNULL_REF;
                        spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                                getter.name, getter.desc, setter.name, setter.desc,
                                null, null, finalKind, 0, 0);
                        break;
                    }
                }
                if (spec == null) {
                    try {
                        Frame<OpVal>[] clFrames = new Analyzer<>(new OpaqueInterpreter(Map.of(), Map.of(), true)).analyze(cn.name, cl);
                        AbstractInsnNode[] clArr = cl.instructions.toArray();
                        for (int i = 0; i < clArr.length; i++) {
                            if (clFrames[i] != null && clArr[i] instanceof MethodInsnNode sm && sm.getOpcode() == Opcodes.INVOKESTATIC
                                    && sm.owner.equals(cn.name) && sm.name.equals(setter.name) && sm.desc.equals(setter.desc)) {
                                OpVal argVal = clFrames[i].getStack(clFrames[i].getStackSize() - 1);
                                if (isInt && argVal.kind == OpVal.Kind.OPAQUE_INT) {
                                    int setVal = argVal.intVal;
                                    int finalNegVal = (negGetter != null) ? (setVal == 0 ? negWhenZero : negWhenNonZero) : 0;
                                    spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                                            getter.name, getter.desc, setter.name, setter.desc,
                                            negGetter != null ? negGetter.name : null, negGetter != null ? negGetter.desc : null,
                                            PredKind.INT_CONST, setVal, finalNegVal);
                                    break;
                                } else if (!isInt && argVal.kind == OpVal.Kind.NULL_REF) {
                                    spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                                            getter.name, getter.desc, setter.name, setter.desc, null, null, PredKind.NULL_REF, 0, 0);
                                    break;
                                } else if (!isInt && argVal.kind == OpVal.Kind.NONNULL_REF) {
                                    spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                                            getter.name, getter.desc, setter.name, setter.desc, null, null, PredKind.NONNULL_REF, 0, 0);
                                    break;
                                }
                            }
                        }
                    } catch (AnalyzerException ignored) {}
                }
            }
            if (spec == null && (negGetter != null || fn.name.startsWith("4") || fn.name.startsWith("AdvancedAntiSkid")
                    || (fn.desc.startsWith("[L") && fn.name.length() <= 2))) {
                if (isInt) {
                    int finalNegVal = (negGetter != null) ? negWhenZero : 0;
                    spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                            getter.name, getter.desc, setter.name, setter.desc,
                            negGetter != null ? negGetter.name : null, negGetter != null ? negGetter.desc : null,
                            PredKind.INT_CONST, 0, finalNegVal);
                } else {
                    spec = new OpaqueClassSpec(cn.name, fn.name, fn.desc,
                            getter.name, getter.desc, setter.name, setter.desc, null, null, PredKind.NULL_REF, 0, 0);
                }
            }
            if (spec != null) found.add(spec);
        }
        return found;
    }

    static boolean isOpaqueHelperMethod(String owner, MethodNode m, List<OpaqueClassSpec> specs) {
        for (OpaqueClassSpec sp : specs) {
            if (!sp.owner.equals(owner)) continue;
            if ((m.name.equals(sp.getterName) && m.desc.equals(sp.getterDesc))
                    || (m.name.equals(sp.setterName) && m.desc.equals(sp.setterDesc))
                    || (sp.negGetterName != null && m.name.equals(sp.negGetterName) && m.desc.equals(sp.negGetterDesc))) {
                return true;
            }
        }
        return false;
    }

    static void stripOpaqueClinitInit(MethodNode cl, OpaqueClassSpec sp) {
        List<AbstractInsnNode> cli = ZkmLongKeyEngine.realInsns(cl.instructions);
        for (int i = 0; i < cli.size() - 3; i++) {
            if (!(cli.get(i) instanceof MethodInsnNode mi) || mi.getOpcode() != Opcodes.INVOKESTATIC || !mi.owner.equals(sp.owner)) continue;
            boolean match = (mi.name.equals(sp.getterName) && mi.desc.equals(sp.getterDesc))
                    || (sp.negGetterName != null && mi.name.equals(sp.negGetterName) && mi.desc.equals(sp.negGetterDesc));
            if (!match) continue;
            if (!(cli.get(i + 1) instanceof JumpInsnNode)) continue;
            for (int j = i + 2; j < Math.min(i + 7, cli.size()); j++) {
                if (cli.get(j) instanceof MethodInsnNode sm && sm.getOpcode() == Opcodes.INVOKESTATIC
                        && sm.owner.equals(sp.owner) && sm.name.equals(sp.setterName) && sm.desc.equals(sp.setterDesc)) {
                    for (int k = i; k <= j; k++) cl.instructions.remove(cli.get(k));
                    return;
                }
            }
        }
        // Pattern B: replace any remaining direct `INVOKESTATIC sp.owner.setter(...)V` in <clinit> with stack-safe POP!
        boolean replacedAny = false;
        for (AbstractInsnNode ins : cl.instructions.toArray()) {
            if (ins instanceof MethodInsnNode sm && sm.getOpcode() == Opcodes.INVOKESTATIC
                    && sm.owner.equals(sp.owner) && sm.name.equals(sp.setterName) && sm.desc.equals(sp.setterDesc)) {
                cl.instructions.set(ins, new InsnNode(Opcodes.POP));
                replacedAny = true;
            }
        }
        if (replacedAny) ZkmRewriter.peepholePopCleanup(cl, Map.of());
    }

    static void scanSignature(String sig, Set<String> declared, Set<String> used, boolean isTypeSig) {
        try {
            SignatureReader sr = new SignatureReader(sig);
            SignatureVisitor sv = new SignatureVisitor(Opcodes.ASM9) {
                @Override public void visitFormalTypeParameter(String name) { declared.add(name); }
                @Override public void visitTypeVariable(String name) { used.add(name); }
            };
            if (isTypeSig) sr.acceptType(sv);
            else sr.accept(sv);
        } catch (Exception ignored) {
            used.add("<INVALID_SIG>");
        }
    }

    /**
     * Statically decrypt & replace inline ZKM 7-key XOR string blocks in `<clinit>` (e.g., OptiFine `__OBFID` in lol):
     *   `bipush outerKey; ldc cipher; iconst_m1; goto L_xor; L_ret: putstatic ...; L_xor: ... tableswitch 0..5 ... intern() ... goto L_ret`
     * Replaces `bipush outerKey; ldc cipher; iconst_m1; goto L_xor` with `ldc decrypted` and prunes the unreachable loop!
     */
    static int cleanInlineXor7Clinit(String owner, MethodNode cl) {
        // Locate the 7-key TABLESWITCH (min=0, max=5) inside cl
        TableSwitchInsnNode ts = null;
        for (AbstractInsnNode ins : cl.instructions) {
            if (ins instanceof TableSwitchInsnNode t && t.min == 0 && t.max == 5 && t.labels.size() == 6) {
                ts = t;
                break;
            }
        }
        if (ts == null) return 0;
        // Extract the 7 integer XOR keys from the 6 case labels + dflt label
        int[] keys = new int[7];
        for (int k = 0; k < 7; k++) {
            LabelNode lbl = (k < 6) ? ts.labels.get(k) : ts.dflt;
            AbstractInsnNode p = lbl.getNext();
            while (p != null && p.getOpcode() < 0) p = p.getNext();
            Integer kv = (p != null) ? ZkmLongKeyEngine.getIntConst(p) : null;
            if (kv == null) return 0;
            keys[k] = kv;
        }
        // Check if the loop applies outerKey (`ixor; ixor; i2c; castore`) vs single `ixor; i2c; castore`
        boolean hasOuterXor = false;
        AbstractInsnNode afterTs = ts.dflt.getNext();
        for (int steps = 0; afterTs != null && steps < 15; steps++, afterTs = afterTs.getNext()) {
            if (afterTs.getOpcode() == Opcodes.IXOR) {
                AbstractInsnNode n1 = afterTs.getNext();
                while (n1 != null && n1.getOpcode() < 0) n1 = n1.getNext();
                if (n1 != null && n1.getOpcode() == Opcodes.IXOR) {
                    hasOuterXor = true;
                    break;
                }
            }
        }
        // Find single-string entry pattern: `[int outerKey;] ldc cipher; iconst_m1; goto L_xor`
        // where L_xor leads to `String.toCharArray()` and the loop ends by jumping back (or falling through) to the label right after `goto L_xor`!
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(cl.instructions);
        int replaced = 0;
        for (int i = 0; i + 3 < ri.size(); i++) {
            Integer outerKey = hasOuterXor ? ZkmLongKeyEngine.getIntConst(ri.get(i)) : Integer.valueOf(0);
            int ldcIdx = hasOuterXor ? i + 1 : i;
            if (outerKey == null || ldcIdx + 2 >= ri.size()) continue;
            if (!(ri.get(ldcIdx) instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String cipher)) continue;
            if (ri.get(ldcIdx + 1).getOpcode() != Opcodes.ICONST_M1) continue;
            if (!(ri.get(ldcIdx + 2) instanceof JumpInsnNode jmp) || jmp.getOpcode() != Opcodes.GOTO) continue;
            // Verify jmp.label leads to String.toCharArray() within 6 real insns
            boolean leadsToCharArray = false;
            AbstractInsnNode scan = jmp.label.getNext();
            int sc = 0;
            while (scan != null && sc < 8) {
                if (scan.getOpcode() >= 0) {
                    sc++;
                    if (scan instanceof MethodInsnNode mi && mi.owner.equals("java/lang/String") && mi.name.equals("toCharArray")) {
                        leadsToCharArray = true; break;
                    }
                }
                scan = scan.getNext();
            }
            if (!leadsToCharArray) continue;
            // Verify there are NO OTHER jumps into jmp.label (single-string inline decryptor!)
            int refsToXor = 0;
            for (AbstractInsnNode x : cl.instructions) {
                if (x instanceof JumpInsnNode jx && jx.label == jmp.label) refsToXor++;
            }
            if (refsToXor != 1) continue;

            // Decrypt cipher statically!
            char[] cs = cipher.toCharArray();
            for (int c = 0; c < cs.length; c++) {
                cs[c] = (char) (cs[c] ^ outerKey ^ keys[c % 7]);
            }
            String pt = new String(cs);
            // Replace `[outerKey,] ldc cipher, iconst_m1, goto L_xor` with `ldc pt`!
            cl.instructions.insertBefore(ri.get(i), new LdcInsnNode(pt));
            for (int k = i; k <= ldcIdx + 2; k++) cl.instructions.remove(ri.get(k));
            replaced++;
            break;
        }
        if (replaced > 0) {
            ZkmRewriter.removeUnreachable(owner, cl);
            ZkmRewriter.peepholePopCleanup(cl, Map.of());
        }
        return replaced;
    }

    /**
     * Fold mathematically constant unsigned `char` parameter sign tests (`ILOAD charSlot; IFLT/IFGE`):
     * In JVM, a `char` parameter is always in 0..65535 (>= 0). If the slot is never written by ISTORE/IINC,
     * `IFLT` is always FALSE and `IFGE` is always TRUE!
     */
    static int foldUnsignedCharParamJumps(String owner, MethodNode mn) {
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Set<Integer> charSlots = new HashSet<>();
        int slot = ((mn.access & Opcodes.ACC_STATIC) != 0) ? 0 : 1;
        for (Type t : argTypes) {
            if (t == Type.CHAR_TYPE) charSlots.add(slot);
            slot += t.getSize();
        }
        if (charSlots.isEmpty()) return 0;
        // Remove any charSlot that is ever modified by ISTORE or IINC
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ISTORE) charSlots.remove(vi.var);
            else if (ins instanceof IincInsnNode ii) charSlots.remove(ii.var);
        }
        if (charSlots.isEmpty()) return 0;

        int folded = 0;
        for (AbstractInsnNode ins : mn.instructions.toArray()) {
            if (ins instanceof JumpInsnNode ji) {
                int op = ji.getOpcode();
                if (op != Opcodes.IFLT && op != Opcodes.IFGE) continue;
                AbstractInsnNode prev = ZkmRewriter.prevSameBlock(ji);
                if (prev instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ILOAD && charSlots.contains(vi.var)) {
                    mn.instructions.remove(vi);
                    if (op == Opcodes.IFGE) {
                        mn.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                    } else {
                        mn.instructions.remove(ji);
                    }
                    folded++;
                }
            }
        }
        if (folded > 0) {
            ZkmRewriter.removeUnreachable(owner, mn);
            ZkmRewriter.peepholePopCleanup(mn, Map.of());
        }
        return folded;
    }

    // =========================================================================
    // Post-pass 1: Clean leftover <clinit> DES/CBC/NoPadding blocks
    // =========================================================================
    public static void cleanClinitDesNoPad(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: ZkmFlowCleaner clean-clinit-nopad <inJar> <outJar> <libsJar>");
            System.exit(1);
        }
        String inJar = args[0], outJar = args[1], libsJar = args[2];

        Map<String, String> libSupers = new HashMap<>();
        Set<String> libInterfaces = new HashSet<>();
        if (libsJar != null && !libsJar.equals("-") && new File(libsJar).exists()) {
            try (ZipFile lzf = new ZipFile(libsJar)) {
                Enumeration<? extends ZipEntry> en = lzf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (!ze.getName().endsWith(".class")) continue;
                    ClassReader cr = new ClassReader(lzf.getInputStream(ze).readAllBytes());
                    libSupers.put(cr.getClassName(), cr.getSuperName());
                    if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) libInterfaces.add(cr.getClassName());
                }
            }
        }

        Map<String, ClassNode> allClasses = new LinkedHashMap<>();
        Map<String, byte[]> rawBytes = new LinkedHashMap<>();
        try (ZipFile zf = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (ze.isDirectory()) continue;
                byte[] b = zf.getInputStream(ze).readAllBytes();
                rawBytes.put(ze.getName(), b);
                if (ze.getName().endsWith(".class")) {
                    ClassNode cn = new ClassNode();
                    new ClassReader(b).accept(cn, 0);
                    allClasses.put(cn.name, cn);
                }
            }
        }

        int classesTouched = 0, singleCleaned = 0, arrayCleaned = 0, deadTableStripped = 0, failed = 0, stillRemaining = 0;
        Set<String> modified = new HashSet<>();

        for (ClassNode cn : allClasses.values()) {
            if (cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader"))) continue;
            MethodNode cl = cn.methods.stream().filter(m -> m.name.equals("<clinit>") && m.instructions.size() > 0).findFirst().orElse(null);
            if (cl == null || !ZkmDeobfuscator.containsLdc(cl, "DES/CBC/NoPadding")) continue;

            Map<String, Long> classKeyFields = new HashMap<>();
            List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(cl.instructions);
            for (int i = 0; i < ri.size() - 1; i++) {
                if (ri.get(i) instanceof LdcInsnNode ldc && ldc.cst instanceof Long lv
                        && ri.get(i + 1) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(cn.name) && fi.desc.equals("J")) {
                    classKeyFields.put(cn.name + "." + fi.name, lv);
                }
            }
            for (FieldNode fn : cn.fields) {
                if (fn.desc.equals("J") && fn.value instanceof Long lv) {
                    classKeyFields.putIfAbsent(cn.name + "." + fn.name, lv);
                }
            }

            try {
                ZkmDeobfuscator.ConstInterpreter interp = new ZkmDeobfuscator.ConstInterpreter(classKeyFields, Map.of(), null);
                new Analyzer<>(interp).analyze(cn.name, cl);
            } catch (Exception ex) {
                System.err.println("  [WARN] Analyzer failed on " + cn.name + ".<clinit>: " + ex.getMessage());
                failed++;
                continue;
            }

            boolean changedClass = false;
            for (int guard = 0; guard < 6; guard++) {
                AbstractInsnNode[] insns = cl.instructions.toArray();
                int startIdx = -1;
                for (int i = 0; i < insns.length; i++) {
                    if (insns[i] instanceof LdcInsnNode l && "DES/CBC/NoPadding".equals(l.cst)) {
                        startIdx = i;
                        break;
                    }
                }
                if (startIdx < 0) break;

                int initIdx = -1;
                Long desKey = null;
                for (int i = startIdx + 1; i < insns.length; i++) {
                    if (insns[i] instanceof MethodInsnNode mi && mi.owner.equals("javax/crypto/Cipher") && mi.name.equals("init")) {
                        initIdx = i;
                        break;
                    }
                    if (desKey == null && insns[i] instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.LLOAD) {
                        desKey = evalLocalLongAtClinit(cn.name, cl, classKeyFields, vi.var);
                    }
                }
                if (initIdx < 0 || desKey == null) {
                    System.err.println("  [WARN] Could not locate Cipher.init/desKey in " + cn.name + " (initIdx=" + initIdx + ", desKey=" + desKey + ")");
                    failed++;
                    break;
                }

                int n1 = nextRealIdx(insns, initIdx);
                if (n1 < 0) { failed++; break; }

                if (insns[n1] instanceof LdcInsnNode ldcLong && ldcLong.cst instanceof Long cipherLong) {
                    int n2 = nextRealIdx(insns, n1);
                    int n3 = (n2 >= 0) ? nextRealIdx(insns, n2) : -1;
                    if (n2 >= 0 && n3 >= 0 && insns[n3] instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO) {
                        long plain = ZkmDesHelper.decryptLongNoPadding(cipherLong, desKey);
                        AbstractInsnNode anchor = insns[n3].getNext();
                        for (int k = startIdx; k <= n3; k++) {
                            if (!(insns[k] instanceof LabelNode)) cl.instructions.remove(insns[k]);
                        }
                        cl.instructions.insertBefore(anchor, ZkmRewriter.makeLongInsn(plain));
                        ZkmRewriter.removeUnreachable(cn.name, cl);
                        singleCleaned++;
                        changedClass = true;
                        continue;
                    }
                }

                Integer arrLen = ZkmLongKeyEngine.getIntConst(insns[n1]);
                int n2 = nextRealIdx(insns, n1);
                int n3 = (n2 >= 0) ? nextRealIdx(insns, n2) : -1;
                if (arrLen != null && n2 >= 0 && n3 >= 0
                        && insns[n2] instanceof IntInsnNode iin && iin.getOpcode() == Opcodes.NEWARRAY && iin.operand == Opcodes.T_LONG
                        && insns[n3] instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.ASTORE) {
                    int arrVar = sv.var;
                    List<String> chunks = new ArrayList<>();
                    int lastIfIdx = -1;
                    for (int i = n3 + 1; i < insns.length; i++) {
                        AbstractInsnNode ins = insns[i];
                        if (ins instanceof LdcInsnNode l && "DES/CBC/NoPadding".equals(l.cst)) break;
                        if (ins instanceof MethodInsnNode mi && mi.owner.equals("javax/crypto/Cipher") && mi.name.equals("doFinal")) break;
                        if (ins instanceof TableSwitchInsnNode || ins instanceof LookupSwitchInsnNode) break;
                        if (ins.getOpcode() == Opcodes.RETURN) break;
                        if (ins instanceof LdcInsnNode l && l.cst instanceof String s && !"ISO-8859-1".equals(s)) {
                            int nxt = nextRealIdx(insns, i);
                            if (nxt >= 0 && insns[nxt].getOpcode() == Opcodes.DUP) nxt = nextRealIdx(insns, nxt);
                            if (nxt >= 0 && insns[nxt] instanceof VarInsnNode && insns[nxt].getOpcode() == Opcodes.ASTORE) {
                                chunks.add(s);
                            }
                        }
                        if (ins instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.IF_ICMPLT) {
                            lastIfIdx = i;
                        }
                    }

                    List<Long> decrypted = new ArrayList<>();
                    for (String ch : chunks) {
                        byte[] raw = ch.getBytes(StandardCharsets.ISO_8859_1);
                        for (int off = 0; off + 8 <= raw.length; off += 8) {
                            long v = ((long) (raw[off] & 0xFF) << 56)
                                    | ((long) (raw[off + 1] & 0xFF) << 48)
                                    | ((long) (raw[off + 2] & 0xFF) << 40)
                                    | ((long) (raw[off + 3] & 0xFF) << 32)
                                    | ((long) (raw[off + 4] & 0xFF) << 24)
                                    | ((long) (raw[off + 5] & 0xFF) << 16)
                                    | ((long) (raw[off + 6] & 0xFF) << 8)
                                    | ((long) (raw[off + 7] & 0xFF));
                            decrypted.add(ZkmDesHelper.decryptLongNoPadding(v, desKey));
                        }
                    }

                    if (lastIfIdx < 0 || decrypted.size() != arrLen) {
                        System.err.println("  [WARN] Array mismatch in " + cn.name + ": expected=" + arrLen
                                + " got=" + decrypted.size() + " chunks=" + chunks.size() + " lastIf=" + lastIfIdx);
                        failed++;
                        break;
                    }

                    AbstractInsnNode afterLoop = insns[lastIfIdx].getNext();
                    int a1 = nextRealIdx(insns, lastIfIdx);
                    int a2 = (a1 >= 0) ? nextRealIdx(insns, a1) : -1;
                    boolean strippedDeadTable = false;
                    if (a1 >= 0 && a2 >= 0
                            && insns[a1] instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.ALOAD && lv.var == arrVar
                            && insns[a2] instanceof FieldInsnNode pfi && pfi.getOpcode() == Opcodes.PUTSTATIC
                            && pfi.owner.equals(cn.name) && pfi.desc.equals("[J")
                            && !isFieldUsedOutsideClinit(cn, pfi.name, pfi.desc)) {
                        int endDrop = a2;
                        int a3 = nextRealIdx(insns, a2);
                        int a4 = (a3 >= 0) ? nextRealIdx(insns, a3) : -1;
                        int a5 = (a4 >= 0) ? nextRealIdx(insns, a4) : -1;
                        String cacheField = null;
                        if (a3 >= 0 && a4 >= 0 && a5 >= 0
                                && ZkmLongKeyEngine.getIntConst(insns[a3]) != null
                                && insns[a4] instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY
                                && insns[a5] instanceof FieldInsnNode cfi && cfi.getOpcode() == Opcodes.PUTSTATIC
                                && cfi.owner.equals(cn.name)
                                && !isFieldUsedOutsideClinit(cn, cfi.name, cfi.desc)) {
                            endDrop = a5;
                            cacheField = cfi.name;
                        }
                        for (int k = startIdx; k <= endDrop; k++) {
                            if (!(insns[k] instanceof LabelNode)) cl.instructions.remove(insns[k]);
                        }
                        final String df1 = pfi.name, df2 = cacheField;
                        cn.fields.removeIf(f -> f.name.equals(df1) || (df2 != null && f.name.equals(df2)));
                        ZkmRewriter.removeUnreachable(cn.name, cl);
                        deadTableStripped++;
                        strippedDeadTable = true;
                        changedClass = true;
                    }

                    if (!strippedDeadTable) {
                        InsnList initArr = new InsnList();
                        initArr.add(ZkmRewriter.makeIntInsn(arrLen));
                        initArr.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
                        initArr.add(new VarInsnNode(Opcodes.ASTORE, arrVar));
                        for (int k = 0; k < arrLen; k++) {
                            initArr.add(new VarInsnNode(Opcodes.ALOAD, arrVar));
                            initArr.add(ZkmRewriter.makeIntInsn(k));
                            initArr.add(ZkmRewriter.makeLongInsn(decrypted.get(k)));
                            initArr.add(new InsnNode(Opcodes.LASTORE));
                        }
                        for (int k = startIdx; k <= lastIfIdx; k++) {
                            if (!(insns[k] instanceof LabelNode)) cl.instructions.remove(insns[k]);
                        }
                        cl.instructions.insertBefore(afterLoop, initArr);
                        ZkmRewriter.removeUnreachable(cn.name, cl);
                        arrayCleaned++;
                        changedClass = true;
                    }
                    continue;
                }

                System.err.println("  [WARN] Unrecognized DES/CBC/NoPadding shape in " + cn.name + " after Cipher.init: op=" + insns[n1].getOpcode());
                failed++;
                break;
            }

            if (changedClass) {
                ZkmRewriter.removeDeadLocalStores(cl, classKeyFields);
                ZkmRewriter.peepholePopCleanup(cl, classKeyFields);
                ZkmRewriter.removeUnreachable(cn.name, cl);
                stripUnusedZkmMapFields(cn, cl);
                classesTouched++;
                modified.add(cn.name);
            }
            if (ZkmDeobfuscator.containsLdc(cl, "DES/CBC/NoPadding")) stillRemaining++;
        }

        int verifyOk = 0, verifyErr = 0;
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outJar))) {
            for (Map.Entry<String, byte[]> entry : rawBytes.entrySet()) {
                String name = entry.getKey();
                if (!name.endsWith(".class")) {
                    zos.putNextEntry(new ZipEntry(name));
                    zos.write(entry.getValue());
                    zos.closeEntry();
                    continue;
                }
                String internal = name.substring(0, name.length() - 6);
                if (!modified.contains(internal)) {
                    zos.putNextEntry(new ZipEntry(name));
                    zos.write(entry.getValue());
                    zos.closeEntry();
                    continue;
                }
                ClassNode cn = allClasses.get(internal);
                ZkmRewriter.sanitizeMethodMeta(cn);
                byte[] bytes;
                try {
                    ZkmRewriter.StaticClassWriter cw = new ZkmRewriter.StaticClassWriter(allClasses, libSupers, libInterfaces);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                } catch (Throwable t) {
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                }
                try {
                    ClassNode chk = new ClassNode();
                    new ClassReader(bytes).accept(chk, 0);
                    for (MethodNode m : chk.methods) {
                        if (m.instructions.size() > 0) new Analyzer<>(new BasicVerifier()).analyze(chk.name, m);
                    }
                    verifyOk++;
                } catch (Throwable vt) {
                    verifyErr++;
                    System.err.println("  [VERIFY ERR] " + internal + ": " + vt.getMessage());
                }
                zos.putNextEntry(new ZipEntry(name));
                zos.write(bytes);
                zos.closeEntry();
            }
        }
        System.out.printf("CleanClinitDesNoPad DONE: classes=%d, single=%d, arrInlined=%d, deadTableStripped=%d, failed=%d, stillRemaining=%d | verifyOk=%d, verifyErr=%d%n",
                classesTouched, singleCleaned, arrayCleaned, deadTableStripped, failed, stillRemaining, verifyOk, verifyErr);
    }

    private static Long evalLocalLongAtClinit(String owner, MethodNode cl, Map<String, Long> classKeyFields, int targetVar) {
        try {
            ZkmDeobfuscator.ConstInterpreter interp = new ZkmDeobfuscator.ConstInterpreter(classKeyFields, Map.of(), null);
            Frame<ZkmDeobfuscator.ConstVal>[] frames = new Analyzer<>(interp).analyze(owner, cl);
            AbstractInsnNode[] insns = cl.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                if (frames[i] != null && insns[i] instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.LLOAD && vi.var == targetVar) {
                    ZkmDeobfuscator.ConstVal v = frames[i].getLocal(targetVar);
                    if (v != null && v.isConst()) return v.val;
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static int nextRealIdx(AbstractInsnNode[] insns, int idx) {
        for (int i = idx + 1; i < insns.length; i++) {
            if (insns[i].getOpcode() >= 0) return i;
        }
        return -1;
    }

    private static boolean isFieldUsedOutsideClinit(ClassNode cn, String name, String desc) {
        for (MethodNode m : cn.methods) {
            if (m.name.equals("<clinit>")) continue;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.owner.equals(cn.name) && fi.name.equals(name) && fi.desc.equals(desc)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void stripUnusedZkmMapFields(ClassNode cn, MethodNode cl) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(cl.instructions);
        for (int i = 0; i + 4 < ri.size(); i++) {
            if (ri.get(i) instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.NEW && ti.desc.equals("java/util/HashMap")
                    && ri.get(i + 1).getOpcode() == Opcodes.DUP
                    && Integer.valueOf(13).equals(ZkmLongKeyEngine.getIntConst(ri.get(i + 2)))
                    && ri.get(i + 3) instanceof MethodInsnNode mi && mi.owner.equals("java/util/HashMap") && mi.name.equals("<init>")
                    && ri.get(i + 4) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                    && fi.owner.equals(cn.name) && fi.desc.equals("Ljava/util/Map;")
                    && !isFieldUsedOutsideClinit(cn, fi.name, fi.desc)) {
                for (int k = 0; k < 5; k++) cl.instructions.remove(ri.get(i + k));
                final String mf = fi.name;
                cn.fields.removeIf(f -> f.name.equals(mf) && f.desc.equals("Ljava/util/Map;"));
            }
        }
    }

    // =========================================================================
    // Post-pass 2: Strip remaining fake catches, dead code & repair lambda handles
    // =========================================================================
    public static void cleanDeadCatches(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: ZkmFlowCleaner clean-dead-catches <inJar> <outDir> <class...>");
            System.exit(1);
        }
        String jarPath = args[0];
        String outDir = args[1];
        Files.createDirectories(Path.of(outDir));
        List<String> targets = Arrays.asList(args).subList(2, args.length);
        try (ZipFile zf = new ZipFile(jarPath)) {
            for (String cls : targets) {
                ZipEntry ze = zf.getEntry(cls + ".class");
                if (ze == null) { System.err.println("MISSING: " + cls); continue; }
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);

                Set<String> rethrowHelpers = new HashSet<>();
                for (MethodNode m : cn.methods) {
                    if ((m.access & Opcodes.ACC_STATIC) == 0) continue;
                    List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
                    if (ri.size() == 2 && ri.get(0).getOpcode() == Opcodes.ALOAD && ri.get(1).getOpcode() == Opcodes.ARETURN) {
                        rethrowHelpers.add(m.name + m.desc);
                    }
                }

                int removedTcb = 0, removedInsns = 0;
                for (MethodNode m : cn.methods) {
                    if (m.instructions == null || m.instructions.size() == 0) continue;
                    if (m.tryCatchBlocks != null) {
                        Iterator<TryCatchBlockNode> it = m.tryCatchBlocks.iterator();
                        while (it.hasNext()) {
                            TryCatchBlockNode tcb = it.next();
                            AbstractInsnNode h = nextRealNode(tcb.handler);
                            if (h instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                                    && mi.owner.equals(cn.name) && rethrowHelpers.contains(mi.name + mi.desc)) {
                                AbstractInsnNode h2 = nextRealNode(h.getNext());
                                if (h2 != null && h2.getOpcode() == Opcodes.ATHROW) {
                                    it.remove();
                                    removedTcb++;
                                    continue;
                                }
                            }
                            if (h != null && h.getOpcode() == Opcodes.ATHROW) {
                                it.remove();
                                removedTcb++;
                            }
                        }
                    }
                    try {
                        Analyzer<BasicValue> an = new Analyzer<>(new BasicInterpreter());
                        Frame<BasicValue>[] frames = an.analyze(cn.name, m);
                        AbstractInsnNode[] arr = m.instructions.toArray();
                        for (int i = 0; i < arr.length; i++) {
                            if (frames[i] == null && arr[i].getOpcode() >= 0) {
                                m.instructions.remove(arr[i]);
                                removedInsns++;
                            }
                        }
                        arr = m.instructions.toArray();
                        for (int i = 0; i < arr.length; i++) {
                            if (arr[i] instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO) {
                                AbstractInsnNode cur = ji.getNext();
                                boolean fallsThrough = false;
                                while (cur != null && cur.getOpcode() < 0) {
                                    if (cur == ji.label) { fallsThrough = true; break; }
                                    cur = cur.getNext();
                                }
                                if (fallsThrough) {
                                    m.instructions.remove(ji);
                                    removedInsns++;
                                }
                            }
                        }
                        for (AbstractInsnNode ins : m.instructions.toArray()) {
                            if (ins instanceof FrameNode) m.instructions.remove(ins);
                        }
                    } catch (Exception ex) {
                        System.err.println("  Analyze warn " + cls + "." + m.name + ": " + ex.getMessage());
                    }
                }
                cn.methods.removeIf(m -> (m.access & Opcodes.ACC_STATIC) != 0 && rethrowHelpers.contains(m.name + m.desc));

                Set<String> methodKeys = new HashSet<>();
                for (MethodNode m : cn.methods) methodKeys.add(m.name + m.desc);
                for (MethodNode m : new ArrayList<>(cn.methods)) {
                    if (m.instructions == null) continue;
                    for (AbstractInsnNode ins : m.instructions.toArray()) {
                        if (ins instanceof InvokeDynamicInsnNode indy && indy.bsmArgs != null) {
                            for (int bi = 0; bi < indy.bsmArgs.length; bi++) {
                                if (indy.bsmArgs[bi] instanceof Handle h && h.getOwner().equals(cn.name)
                                        && !methodKeys.contains(h.getName() + h.getDesc())) {
                                    MethodNode match = null;
                                    for (MethodNode cand : cn.methods) {
                                        if (cand.desc.equals(h.getDesc()) && (cand.name.equals("m_" + h.getName()) || cand.name.startsWith("m_" + h.getName() + "_"))) {
                                            match = cand; break;
                                        }
                                    }
                                    if (match == null) {
                                        for (MethodNode cand : cn.methods) {
                                            if (cand.desc.equals(h.getDesc())) { match = cand; break; }
                                        }
                                    }
                                    if (match != null) {
                                        indy.bsmArgs[bi] = new Handle(h.getTag(), h.getOwner(), match.name, h.getDesc(), h.isInterface());
                                        System.out.println("  Fixed Lambda Handle in " + cls + ": " + h.getName() + " -> " + match.name);
                                    } else if (Type.getArgumentTypes(h.getDesc()).length == 1
                                            && Type.getReturnType(h.getDesc()).equals(Type.getArgumentTypes(h.getDesc())[0])) {
                                        String synName = "lambda$id$" + h.getName();
                                        MethodNode syn = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                                synName, h.getDesc(), null, null);
                                        syn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
                                        syn.instructions.add(new InsnNode(Opcodes.ARETURN));
                                        cn.methods.add(syn);
                                        methodKeys.add(synName + h.getDesc());
                                        indy.bsmArgs[bi] = new Handle(h.getTag(), h.getOwner(), synName, h.getDesc(), h.isInterface());
                                        System.out.println("  Restored identity lambda in " + cls + ": " + h.getName() + " -> " + synName);
                                    }
                                }
                            }
                        }
                    }
                }

                ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                cn.accept(cw);
                Path outP = Path.of(outDir, cls + ".class");
                Files.createDirectories(outP.getParent());
                Files.write(outP, cw.toByteArray());
                System.out.printf("Cleaned %s: removedTcb=%d, removedInsns=%d, helpers=%d%n", cls, removedTcb, removedInsns, rethrowHelpers.size());
            }
        }
    }

    // =========================================================================
    // Post-pass 3: Fold custom-array/guarded opaque predicate getters & dead branches
    // =========================================================================
    private static final class FoldOpaquePass {
        enum Kind { TOP1, TOP2, NULL, NONNULL, ZERO, NONZERO }

        static final class OVal implements Value {
            static final OVal TOP1 = new OVal(Kind.TOP1, 1);
            static final OVal TOP2 = new OVal(Kind.TOP2, 2);
            static final OVal NULL = new OVal(Kind.NULL, 1);
            static final OVal NONNULL = new OVal(Kind.NONNULL, 1);
            static final OVal ZERO = new OVal(Kind.ZERO, 1);
            static final OVal NONZERO = new OVal(Kind.NONZERO, 1);

            final Kind kind;
            final int size;
            OVal(Kind k, int s) { this.kind = k; this.size = s; }
            @Override public int getSize() { return size; }
            @Override public boolean equals(Object o) { return o instanceof OVal v && v.kind == kind && v.size == size; }
            @Override public int hashCode() { return kind.ordinal() * 31 + size; }
        }

        static final Map<String, OVal> OPAQUE_GETTERS = new HashMap<>();

        static void loadGettersTsv(String path) throws IOException {
            for (String line : Files.readAllLines(Path.of(path), StandardCharsets.UTF_8)) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] parts = line.split("\t");
                if (parts.length < 2) continue;
                OVal val = switch (parts[1].trim().toUpperCase(Locale.ROOT)) {
                    case "NULL" -> OVal.NULL;
                    case "NONNULL" -> OVal.NONNULL;
                    case "ZERO" -> OVal.ZERO;
                    case "NONZERO" -> OVal.NONZERO;
                    default -> null;
                };
                if (val != null) OPAQUE_GETTERS.put(parts[0].trim(), val);
            }
        }

        static class OInterp extends Interpreter<OVal> {
            OInterp() { super(Opcodes.ASM9); }
            @Override public OVal newValue(Type t) {
                if (t == null) return OVal.TOP1;
                if (t == Type.VOID_TYPE) return null;
                return t.getSize() == 2 ? OVal.TOP2 : OVal.TOP1;
            }
            @Override public OVal newOperation(AbstractInsnNode insn) {
                int op = insn.getOpcode();
                if (op == Opcodes.ACONST_NULL) return OVal.NULL;
                if (op == Opcodes.ICONST_0) return OVal.ZERO;
                if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return OVal.NONZERO;
                if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return ((IntInsnNode) insn).operand == 0 ? OVal.ZERO : OVal.NONZERO;
                if (op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1 || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1) return OVal.TOP2;
                if (op == Opcodes.LDC) {
                    Object c = ((LdcInsnNode) insn).cst;
                    if (c instanceof Long || c instanceof Double) return OVal.TOP2;
                    if (c instanceof Integer iv) return iv == 0 ? OVal.ZERO : OVal.NONZERO;
                    if (c instanceof String) return OVal.NONNULL;
                    return OVal.TOP1;
                }
                if (op == Opcodes.GETSTATIC) return newValue(Type.getType(((FieldInsnNode) insn).desc));
                if (op == Opcodes.NEW) return OVal.NONNULL;
                return OVal.TOP1;
            }
            @Override public OVal copyOperation(AbstractInsnNode insn, OVal v) { return v; }
            @Override public OVal unaryOperation(AbstractInsnNode insn, OVal v) {
                int op = insn.getOpcode();
                if (op == Opcodes.CHECKCAST) return v;
                if (op == Opcodes.NEWARRAY || op == Opcodes.ANEWARRAY) return OVal.NONNULL;
                if (op == Opcodes.GETFIELD) return newValue(Type.getType(((FieldInsnNode) insn).desc));
                if (op == Opcodes.I2L || op == Opcodes.I2D || op == Opcodes.F2L || op == Opcodes.F2D || op == Opcodes.LNEG || op == Opcodes.DNEG || op == Opcodes.L2D || op == Opcodes.D2L) return OVal.TOP2;
                if (op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT || op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE
                        || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH
                        || op == Opcodes.IRETURN || op == Opcodes.LRETURN || op == Opcodes.FRETURN || op == Opcodes.DRETURN || op == Opcodes.ARETURN
                        || op == Opcodes.PUTSTATIC || op == Opcodes.ATHROW || op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT) return null;
                return OVal.TOP1;
            }
            @Override public OVal binaryOperation(AbstractInsnNode insn, OVal v1, OVal v2) {
                int op = insn.getOpcode();
                if (op == Opcodes.LALOAD || op == Opcodes.DALOAD || op == Opcodes.LADD || op == Opcodes.LSUB || op == Opcodes.LMUL
                        || op == Opcodes.LDIV || op == Opcodes.LREM || op == Opcodes.LSHL || op == Opcodes.LSHR || op == Opcodes.LUSHR
                        || op == Opcodes.LAND || op == Opcodes.LOR || op == Opcodes.LXOR
                        || op == Opcodes.DADD || op == Opcodes.DSUB || op == Opcodes.DMUL || op == Opcodes.DDIV || op == Opcodes.DREM) return OVal.TOP2;
                if (op == Opcodes.PUTFIELD || (op >= Opcodes.IF_ICMPEQ && op <= Opcodes.IF_ACMPNE)) return null;
                return OVal.TOP1;
            }
            @Override public OVal ternaryOperation(AbstractInsnNode insn, OVal v1, OVal v2, OVal v3) { return null; }
            @Override public OVal naryOperation(AbstractInsnNode insn, List<? extends OVal> values) {
                if (insn instanceof MethodInsnNode mi) {
                    if (mi.getOpcode() == Opcodes.INVOKESTATIC) {
                        OVal known = OPAQUE_GETTERS.get(mi.owner + "." + mi.name + mi.desc);
                        if (known != null) return known;
                    }
                    return newValue(Type.getReturnType(mi.desc));
                }
                if (insn instanceof InvokeDynamicInsnNode indy) return newValue(Type.getReturnType(indy.desc));
                if (insn.getOpcode() == Opcodes.MULTIANEWARRAY) return OVal.NONNULL;
                return OVal.TOP1;
            }
            @Override public void returnOperation(AbstractInsnNode insn, OVal v, OVal exp) {}
            @Override public OVal merge(OVal v1, OVal v2) {
                if (v1.equals(v2)) return v1;
                return (v1.size == 2 || v2.size == 2) ? OVal.TOP2 : OVal.TOP1;
            }
        }
    }

    public static void foldOpaqueAndClean(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: ZkmFlowCleaner fold-opaque <inJar> <outDir> [--getters <tsv>] <class...>");
            System.exit(1);
        }
        String jarPath = args[0];
        String outDir = args[1];
        Files.createDirectories(Path.of(outDir));
        List<String> targets = new ArrayList<>();
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--getters") && i + 1 < args.length) {
                FoldOpaquePass.loadGettersTsv(args[++i]);
            } else {
                targets.add(args[i]);
            }
        }
        try (ZipFile zf = new ZipFile(jarPath)) {
            for (String cls : targets) {
                ZipEntry ze = zf.getEntry(cls + ".class");
                if (ze == null) { System.err.println("MISSING: " + cls); continue; }
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);

                Set<String> rethrowHelpers = new HashSet<>();
                for (MethodNode m : cn.methods) {
                    if ((m.access & Opcodes.ACC_STATIC) == 0 || m.name.startsWith("lambda$")) continue;
                    List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
                    if (ri.size() == 2 && ri.get(0).getOpcode() == Opcodes.ALOAD && ri.get(1).getOpcode() == Opcodes.ARETURN) {
                        rethrowHelpers.add(m.name + m.desc);
                    }
                }

                int foldedBranches = 0, removedInsns = 0, removedTcb = 0;
                for (MethodNode m : cn.methods) {
                    if (m.instructions == null || m.instructions.size() == 0) continue;
                    if (m.tryCatchBlocks != null) {
                        Iterator<TryCatchBlockNode> it = m.tryCatchBlocks.iterator();
                        while (it.hasNext()) {
                            TryCatchBlockNode tcb = it.next();
                            AbstractInsnNode h = nextRealNode(tcb.handler);
                            if (h instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                                    && mi.owner.equals(cn.name) && rethrowHelpers.contains(mi.name + mi.desc)) {
                                AbstractInsnNode h2 = nextRealNode(h.getNext());
                                if (h2 != null && h2.getOpcode() == Opcodes.ATHROW) { it.remove(); removedTcb++; continue; }
                            }
                            if (h != null && h.getOpcode() == Opcodes.ATHROW) { it.remove(); removedTcb++; }
                        }
                    }

                    for (int pass = 0; pass < 8; pass++) {
                        int changed = 0;
                        for (AbstractInsnNode ins : m.instructions.toArray()) {
                            if (ins instanceof FrameNode) m.instructions.remove(ins);
                        }
                        Frame<FoldOpaquePass.OVal>[] frames;
                        try {
                            frames = new Analyzer<>(new FoldOpaquePass.OInterp()).analyze(cn.name, m);
                        } catch (Exception ex) {
                            break;
                        }
                        AbstractInsnNode[] arr = m.instructions.toArray();
                        for (int i = 0; i < arr.length; i++) {
                            if (frames[i] == null) {
                                if (arr[i].getOpcode() >= 0) { m.instructions.remove(arr[i]); removedInsns++; changed++; }
                                continue;
                            }
                            if (arr[i] instanceof JumpInsnNode ji) {
                                int op = ji.getOpcode();
                                if ((op == Opcodes.IFLT || op == Opcodes.IFLE || op == Opcodes.IFGT || op == Opcodes.IFGE)
                                        && i >= 3 && arr[i - 1].getOpcode() == Opcodes.LCMP
                                        && arr[i - 2].getOpcode() == Opcodes.LCONST_0
                                        && arr[i - 3].getOpcode() == Opcodes.LLOAD) {
                                    boolean taken = (op == Opcodes.IFGT || op == Opcodes.IFGE);
                                    m.instructions.insertBefore(ji, new InsnNode(Opcodes.POP));
                                    if (taken) m.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                                    else m.instructions.remove(ji);
                                    foldedBranches++; changed++;
                                    continue;
                                }
                                if (op == Opcodes.IFNULL || op == Opcodes.IFNONNULL || op == Opcodes.IFEQ || op == Opcodes.IFNE) {
                                    FoldOpaquePass.OVal top = frames[i].getStack(frames[i].getStackSize() - 1);
                                    Boolean taken = null;
                                    if (op == Opcodes.IFNULL && top.kind == FoldOpaquePass.Kind.NULL) taken = true;
                                    else if (op == Opcodes.IFNULL && top.kind == FoldOpaquePass.Kind.NONNULL) taken = false;
                                    else if (op == Opcodes.IFNONNULL && top.kind == FoldOpaquePass.Kind.NONNULL) taken = true;
                                    else if (op == Opcodes.IFNONNULL && top.kind == FoldOpaquePass.Kind.NULL) taken = false;
                                    else if (op == Opcodes.IFEQ && top.kind == FoldOpaquePass.Kind.ZERO) taken = true;
                                    else if (op == Opcodes.IFEQ && top.kind == FoldOpaquePass.Kind.NONZERO) taken = false;
                                    else if (op == Opcodes.IFNE && top.kind == FoldOpaquePass.Kind.NONZERO) taken = true;
                                    else if (op == Opcodes.IFNE && top.kind == FoldOpaquePass.Kind.ZERO) taken = false;
                                    if (taken != null) {
                                        m.instructions.insertBefore(ji, new InsnNode(Opcodes.POP));
                                        if (taken) m.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                                        else m.instructions.remove(ji);
                                        foldedBranches++; changed++;
                                    }
                                }
                            }
                        }
                        if (m.tryCatchBlocks != null) {
                            m.tryCatchBlocks.removeIf(t -> isLabelRangeEmpty(t.start, t.end));
                        }
                        if (changed == 0) break;
                    }
                    for (AbstractInsnNode ins : m.instructions.toArray()) {
                        if (ins instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO) {
                            AbstractInsnNode c = ji.getNext();
                            while (c != null && c.getOpcode() < 0) {
                                if (c == ji.label) { m.instructions.remove(ji); break; }
                                c = c.getNext();
                            }
                        }
                    }
                }
                cn.methods.removeIf(m -> (m.access & Opcodes.ACC_STATIC) != 0 && rethrowHelpers.contains(m.name + m.desc));
                ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                cn.accept(cw);
                Path outP = Path.of(outDir, cls + ".class");
                Files.createDirectories(outP.getParent());
                Files.write(outP, cw.toByteArray());
                System.out.printf("Folded %s: branches=%d, removedInsns=%d, removedTcb=%d%n", cls, foldedBranches, removedInsns, removedTcb);
            }
        }
    }

    private static AbstractInsnNode nextRealNode(AbstractInsnNode n) {
        AbstractInsnNode c = n;
        while (c != null && c.getOpcode() < 0) c = c.getNext();
        return c;
    }

    private static boolean isLabelRangeEmpty(LabelNode start, LabelNode end) {
        AbstractInsnNode c = start;
        while (c != null && c != end) {
            if (c.getOpcode() >= 0) return false;
            c = c.getNext();
        }
        return true;
    }
}
