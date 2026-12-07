import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

import java.util.*;

/**
 * Per-class static decoder & backward key-inverter for ZKM local InvokeDynamic
 * member-hiding tables (ZKM 21/22+).
 */
public class LocalIndyDecoder {

    public static final class ResolvedMember {
        public final int opcode;
        public final String owner;
        public final String name;
        public final String desc;
        public final boolean isField;

        public ResolvedMember(int opcode, String owner, String name, String desc, boolean isField) {
            this.opcode = opcode;
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.isField = isField;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ResolvedMember r)) return false;
            return opcode == r.opcode && isField == r.isField
                    && Objects.equals(owner, r.owner)
                    && Objects.equals(name, r.name)
                    && Objects.equals(desc, r.desc);
        }

        @Override
        public int hashCode() {
            return Objects.hash(opcode, owner, name, desc, isField);
        }

        @Override
        public String toString() {
            return opcode + " " + owner + "." + name + (isField ? ":" : "") + desc;
        }
    }

    public final String ownerClass;
    public final String[] rawA;
    public final String[] directClassA;
    public final int[] shiftTable = new int[64];

    // Per-class tag characters parsed from MethodHandle *(Lookup, MutableCallSite, String, MethodType, long, long)
    public final int tagGetField;
    public final int tagPutField;
    public final int tagGetStatic;
    public final int tagPutStatic;
    public final int tagVirtual;
    public final int tagStatic;
    public final int tagSpecial; // -1 if unused or else-branch
    public final int elseMethodOp; // Opcodes.INVOKESTATIC, INVOKESPECIAL, or INVOKEVIRTUAL

    // Field names of Object[] and String[] in ownerClass (for cleanup!)
    public final String objArrayField;
    public final String strArrayField;
    // Helper method keys (name+desc) belonging to local indy in ownerClass
    public final Set<String> helperMethodKeys = new HashSet<>();

    private LocalIndyDecoder(String ownerClass, String[] rawA, String[] directClassA, int[] shiftTable,
            int tagGetField, int tagPutField, int tagGetStatic, int tagPutStatic,
            int tagVirtual, int tagStatic, int tagSpecial, int elseMethodOp,
            String objArrayField, String strArrayField) {
        this.ownerClass = ownerClass;
        this.rawA = rawA;
        this.directClassA = directClassA;
        System.arraycopy(shiftTable, 0, this.shiftTable, 0, 64);
        this.tagGetField = tagGetField;
        this.tagPutField = tagPutField;
        this.tagGetStatic = tagGetStatic;
        this.tagPutStatic = tagPutStatic;
        this.tagVirtual = tagVirtual;
        this.tagStatic = tagStatic;
        this.tagSpecial = tagSpecial;
        this.elseMethodOp = elseMethodOp;
        this.objArrayField = objArrayField;
        this.strArrayField = strArrayField;
    }

    /** Try to parse a LocalIndyDecoder from ClassNode `cn`, optionally supplemented by NativeZkmExtras. */
    public static LocalIndyDecoder tryParse(ClassNode cn) {
        return tryParse(cn, null);
    }

    public static LocalIndyDecoder tryParse(ClassNode cn, NativeZkmExtras extras) {
        // Case 0: Full native LocalIndy (native a()V + native MethodHandle + native shiftTable)
        if (extras != null && extras.localIndys.containsKey(cn.name) && extras.shiftTables.containsKey(cn.name)) {
            NativeZkmExtras.LocalIndyData li = extras.localIndys.get(cn.name);
            int[] st = extras.shiftTables.get(cn.name);
            String objArrField = null, strArrField = null;
            for (FieldNode fn : cn.fields) {
                if ((fn.access & Opcodes.ACC_STATIC) != 0 && fn.desc.equals("[Ljava/lang/Object;")) objArrField = fn.name;
                if ((fn.access & Opcodes.ACC_STATIC) != 0 && fn.desc.equals("[Ljava/lang/String;")) strArrField = fn.name;
            }
            LocalIndyDecoder dec = new LocalIndyDecoder(
                    cn.name, li.rawA, li.directClassA, st,
                    li.tagGF, li.tagPF, li.tagGS, li.tagPS,
                    li.tagVirt, li.tagStat, li.tagSpec, li.elseOp,
                    objArrField, strArrField);
            return dec;
        }

        // 1. Find the MethodHandle resolver: (Lookup, MutableCallSite, String, MethodType, long, long) -> MethodHandle
        MethodNode mhMethod = null;
        for (MethodNode m : cn.methods) {
            if ((m.access & Opcodes.ACC_STATIC) != 0
                    && m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;Ljava/lang/invoke/MethodType;JJ)Ljava/lang/invoke/MethodHandle;")
                    && m.instructions.size() > 0) {
                mhMethod = m;
                break;
            }
        }
        if (mhMethod == null) return null;

        // 2. Find `a(JJ)I` (64-entry tableswitch) OR use native shiftTable from NativeZkmExtras!
        MethodNode idxMethod = null;
        int[] nativeShiftTable = (extras != null) ? extras.shiftTables.get(cn.name) : null;
        for (MethodNode m : cn.methods) {
            if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.equals("(JJ)I") && m.instructions.size() > 0) {
                for (AbstractInsnNode ins : m.instructions) {
                    if (ins instanceof TableSwitchInsnNode ts && ts.max - ts.min >= 60) {
                        idxMethod = m;
                        break;
                    }
                }
            }
            if (idxMethod != null) break;
        }
        if (idxMethod == null && nativeShiftTable == null) return null;

        // 3. Find the Object[] and String[] field names from `idxMethod` (or from `cn.fields` / `a()V` if idxMethod is native)
        String objArrField = null, strArrField = null;
        if (idxMethod != null) {
            for (AbstractInsnNode ins : idxMethod.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC && fi.owner.equals(cn.name)) {
                    if (fi.desc.equals("[Ljava/lang/Object;") && objArrField == null) objArrField = fi.name;
                    if (fi.desc.equals("[Ljava/lang/String;") && strArrField == null) strArrField = fi.name;
                }
            }
        } else {
            // Find the Object[] field initialized by a()V or <clinit>
            for (MethodNode m : cn.methods) {
                if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.equals("()V") && m.instructions.size() > 0 && !m.name.equals("<clinit>")) {
                    for (AbstractInsnNode ins : m.instructions) {
                        if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC && fi.owner.equals(cn.name)) {
                            if (fi.desc.equals("[Ljava/lang/Object;") && objArrField == null) objArrField = fi.name;
                            if (fi.desc.equals("[Ljava/lang/String;") && strArrField == null) strArrField = fi.name;
                        }
                    }
                    if (objArrField != null) break;
                }
            }
            if (objArrField == null) {
                for (FieldNode fn : cn.fields) {
                    if ((fn.access & Opcodes.ACC_STATIC) != 0 && fn.desc.equals("[Ljava/lang/Object;")) { objArrField = fn.name; break; }
                }
            }
        }
        if (objArrField == null) return null;

        // 4. Find table size from `<clinit>` or pure-Java `$jnicClinit` `ANEWARRAY java/lang/Object; PUTSTATIC objArrField`
        int arrSize = -1;
        MethodNode clinit = null;
        for (MethodNode m : cn.methods) {
            if (m.name.equals("$jnicClinit") && m.desc.equals("()V") && m.instructions.size() > 0) { clinit = m; break; }
        }
        if (clinit == null) {
            for (MethodNode m : cn.methods) {
                if (m.name.equals("<clinit>")) { clinit = m; break; }
            }
        }
        if (clinit != null) {
            List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(clinit.instructions);
            for (int i = 1; i < ri.size() - 1; i++) {
                if (ri.get(i) instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY
                        && ti.desc.equals("java/lang/Object")
                        && ri.get(i + 1) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(objArrField)) {
                    Integer sz = ZkmLongKeyEngine.getIntConst(ri.get(i - 1));
                    if (sz != null) { arrSize = sz; break; }
                }
            }
        }

        // 5. Find table initializer `()V` method(s) that write to `objArrField` (could be `a()V` or split `a()V`, `b()V`, or inline in `<clinit>`)
        List<MethodNode> popMethods = new ArrayList<>();
        for (MethodNode m : cn.methods) {
            if ((m.access & Opcodes.ACC_STATIC) == 0 || m.instructions.size() == 0) continue;
            if (!m.desc.equals("()V")) continue;
            if (m.name.equals("<clinit>") || m.name.equals("$jnicClinit")) continue;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(objArrField)) {
                    popMethods.add(m);
                    break;
                }
            }
        }
        if (popMethods.isEmpty() && clinit != null) {
            popMethods.add(clinit);
        }

        // Determine max index if arrSize wasn't found
        Map<Integer, String> rawMap = new HashMap<>();
        Map<Integer, String> directMap = new HashMap<>();
        int maxIdx = arrSize - 1;
        for (MethodNode pm : popMethods) {
            int mMax = populateDirect(pm, cn.name, objArrField, rawMap, directMap);
            if (mMax > maxIdx) maxIdx = mMax;
        }
        if (arrSize <= 0) arrSize = maxIdx + 1;
        if (arrSize <= 0) return null;

        String[] rawA = new String[arrSize];
        String[] directClassA = new String[arrSize];
        for (Map.Entry<Integer, String> e : rawMap.entrySet()) {
            if (e.getKey() >= 0 && e.getKey() < arrSize) rawA[e.getKey()] = e.getValue();
        }
        for (Map.Entry<Integer, String> e : directMap.entrySet()) {
            if (e.getKey() >= 0 && e.getKey() < arrSize) directClassA[e.getKey()] = e.getValue();
        }

        // 6. Parse 64-entry shiftTable from `idxMethod` (or use nativeShiftTable!)
        int[] shiftTable = new int[64];
        if (idxMethod != null) {
            TableSwitchInsnNode ts = null;
            for (AbstractInsnNode ins : idxMethod.instructions) {
                if (ins instanceof TableSwitchInsnNode t && t.max - t.min >= 60) { ts = t; break; }
            }
            if (ts == null) return null;
            for (int i = 0; i < ts.labels.size(); i++) {
                shiftTable[ts.min + i] = readIntAfterLabel(ts.labels.get(i));
            }
            if (ts.max + 1 < 64) {
                shiftTable[ts.max + 1] = readIntAfterLabel(ts.dflt);
            }
        } else {
            System.arraycopy(nativeShiftTable, 0, shiftTable, 0, 64);
        }

        // 7. Parse the 6 (or 7) per-class tag chars from `mhMethod`!
        int[] tags = parseTagChars(mhMethod);
        if (tags == null) return null;

        LocalIndyDecoder dec = new LocalIndyDecoder(
                cn.name, rawA, directClassA, shiftTable,
                tags[0], tags[1], tags[2], tags[3], tags[4], tags[5], tags[6], tags[7],
                objArrField, strArrField);

        // Record all local-indy helper methods in `cn` for clean removal during rewrite
        dec.helperMethodKeys.add(mhMethod.name + mhMethod.desc);
        if (idxMethod != null) dec.helperMethodKeys.add(idxMethod.name + idxMethod.desc);
        for (MethodNode pm : popMethods) {
            if (!pm.name.equals("<clinit>") && !pm.name.equals("$jnicClinit")) dec.helperMethodKeys.add(pm.name + pm.desc);
        }
        for (MethodNode m : cn.methods) {
            if ((m.access & Opcodes.ACC_STATIC) == 0) continue;
            String d = m.desc;
            if (d.equals("(JJ)Ljava/lang/Class;")
                    || d.equals("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/reflect/Field;")
                    || d.equals("(JJ)Ljava/lang/reflect/Field;")
                    || d.equals("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;I[Ljava/lang/Class;)Ljava/lang/reflect/Method;")
                    || d.equals("(JJ)Ljava/lang/reflect/Method;")
                    || d.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)Ljava/lang/Object;")) {
                dec.helperMethodKeys.add(m.name + m.desc);
            }
        }
        return dec;
    }

    private static int populateDirect(MethodNode mn, String owner, String objArrField,
            Map<Integer, String> rawMap, Map<Integer, String> directMap) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(mn.instructions);
        int maxIdx = -1;
        // Track whether the current array reference being populated is objArrField (true) or strArrField (false)!
        // Pattern in ZKM `a()V`:
        //   GETSTATIC objArrField
        //   DUP; <idx>; LDC str; AASTORE
        //   DUP; <idx>; GETSTATIC Integer.TYPE; AASTORE; GETSTATIC strArrField; <idx>; LDC "java/lang/Integer"; AASTORE
        // Notice: `strArrField` write does NOT have DUP before it (it consumes strArrField, leaving objArrField underneath!).
        // So an AASTORE writes to strArrField iff `ri[i-3]` is `GETSTATIC strArrField`!
        for (int i = 2; i < ri.size(); i++) {
            if (ri.get(i).getOpcode() != Opcodes.AASTORE) continue;
            AbstractInsnNode val = ri.get(i - 1);
            Integer arrIdx = ZkmLongKeyEngine.getIntConst(ri.get(i - 2));
            if (arrIdx == null) continue;
            // Check if this AASTORE targets strArrField instead of objArrField
            if (i >= 3 && ri.get(i - 3) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                    && fi.owner.equals(owner) && !fi.name.equals(objArrField)) {
                continue;
            }
            if (arrIdx > maxIdx) maxIdx = arrIdx;
            if (val instanceof LdcInsnNode ldc) {
                if (ldc.cst instanceof String s) {
                    rawMap.put(arrIdx, s);
                } else if (ldc.cst instanceof Type t) {
                    directMap.put(arrIdx, t.getClassName());
                }
            } else if (val instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC && fi.name.equals("TYPE")) {
                String prim = switch (fi.owner) {
                    case "java/lang/Boolean" -> "boolean";
                    case "java/lang/Byte" -> "byte";
                    case "java/lang/Character" -> "char";
                    case "java/lang/Short" -> "short";
                    case "java/lang/Integer" -> "int";
                    case "java/lang/Long" -> "long";
                    case "java/lang/Float" -> "float";
                    case "java/lang/Double" -> "double";
                    case "java/lang/Void" -> "void";
                    default -> null;
                };
                if (prim != null) directMap.put(arrIdx, prim);
            }
        }
        return maxIdx;
    }

    /**
     * Parse the exact 4 field tags + 2/3 method tags from `MethodHandle a(Lookup, MutableCallSite, String, MethodType, long, long)`.
     * Returns int[7]: {tagGetField, tagPutField, tagGetStatic, tagPutStatic, tagVirtual, tagStatic, tagSpecial}.
     */
    private static int[] parseTagChars(MethodNode mn) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(mn.instructions);
        // Step 1: Collect the 4 field-dispatch tag constants before `INVOKESTATIC c(JJ)Field`
        int fieldCallIdx = -1;
        int methodCallIdx = -1;
        for (int i = 0; i < ri.size(); i++) {
            if (ri.get(i) instanceof MethodInsnNode mi) {
                if (mi.desc.equals("(JJ)Ljava/lang/reflect/Field;") && fieldCallIdx < 0) fieldCallIdx = i;
                if (mi.desc.equals("(JJ)Ljava/lang/reflect/Method;") && methodCallIdx < 0) methodCallIdx = i;
            }
        }
        if (fieldCallIdx < 0 || methodCallIdx < 0) return null;

        // Collect all int constants compared with `charVar` (iload) via IF_ICMPEQ / IF_ICMPNE in [0..fieldCallIdx)
        List<Integer> allFieldTags = new ArrayList<>();
        for (int i = 1; i < fieldCallIdx; i++) {
            int op = ri.get(i).getOpcode();
            if (op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE) {
                Integer c = ZkmLongKeyEngine.getIntConst(ri.get(i - 1));
                if (c != null) allFieldTags.add(c);
            }
        }
        if (allFieldTags.size() != 4) return null;

        // Step 2: Between fieldCallIdx and methodCallIdx, map each Lookup.find* call to its preceding IF_ICMPNE constant
        int tagGF = -1, tagPF = -1, tagGS = -1, tagPS = -1;
        int lastCmp = -1;
        boolean sawFieldLookup = false;
        for (int i = fieldCallIdx + 1; i < methodCallIdx; i++) {
            int op = ri.get(i).getOpcode();
            if (op == Opcodes.IF_ICMPNE || op == Opcodes.IF_ICMPEQ) {
                Integer c = ZkmLongKeyEngine.getIntConst(ri.get(i - 1));
                if (c != null) lastCmp = c;
            } else if (ri.get(i) instanceof MethodInsnNode mi && mi.owner.equals("java/lang/invoke/MethodHandles$Lookup")) {
                sawFieldLookup = true;
                switch (mi.name) {
                    case "findGetter" -> tagGF = lastCmp;
                    case "findSetter" -> tagPF = lastCmp;
                    case "findStaticGetter" -> tagGS = lastCmp;
                    case "findStaticSetter" -> tagPS = lastCmp;
                }
                lastCmp = -1;
            }
        }
        if (!sawFieldLookup) return null;
        // Deduce the 4th (else-branch) field tag from allFieldTags!
        Set<Integer> rem = new LinkedHashSet<>(allFieldTags);
        rem.remove(tagGF); rem.remove(tagPF); rem.remove(tagGS); rem.remove(tagPS);
        if (rem.size() == 1) {
            int last = rem.iterator().next();
            if (tagGF < 0) tagGF = last;
            else if (tagPF < 0) tagPF = last;
            else if (tagGS < 0) tagGS = last;
            else if (tagPS < 0) tagPS = last;
        }

        // Step 3: After methodCallIdx, map findVirtual / findStatic / findSpecial AND identify which is the `else` branch!
        int tagVirt = -1, tagStat = -1, tagSpec = -1;
        int elseOp = Opcodes.INVOKESTATIC;
        lastCmp = -1;
        for (int i = methodCallIdx + 1; i < ri.size(); i++) {
            int op = ri.get(i).getOpcode();
            if (op == Opcodes.IF_ICMPNE || op == Opcodes.IF_ICMPEQ) {
                Integer c = ZkmLongKeyEngine.getIntConst(ri.get(i - 1));
                if (c != null) lastCmp = c;
            } else if (ri.get(i) instanceof MethodInsnNode mi && mi.owner.equals("java/lang/invoke/MethodHandles$Lookup")) {
                switch (mi.name) {
                    case "findVirtual" -> { if (lastCmp >= 0) tagVirt = lastCmp; else elseOp = Opcodes.INVOKEVIRTUAL; }
                    case "findStatic" -> { if (lastCmp >= 0) tagStat = lastCmp; else elseOp = Opcodes.INVOKESTATIC; }
                    case "findSpecial" -> { if (lastCmp >= 0) tagSpec = lastCmp; else elseOp = Opcodes.INVOKESPECIAL; }
                }
                lastCmp = -1;
            }
        }
        return new int[]{tagGF, tagPF, tagGS, tagPS, tagVirt, tagStat, tagSpec, elseOp};
    }

    private static int readIntAfterLabel(LabelNode lbl) {
        AbstractInsnNode cur = lbl.getNext();
        while (cur != null && cur.getOpcode() < 0) cur = cur.getNext();
        Integer v = ZkmLongKeyEngine.getIntConst(cur);
        if (v == null) throw new IllegalStateException("Expected int const after switch label");
        return v;
    }

    public boolean isFieldTag(char tagChar) {
        int c = tagChar;
        return c == tagGetField || c == tagPutField || c == tagGetStatic || c == tagPutStatic;
    }

    public boolean isStaticMethodTag(char tagChar) {
        int c = tagChar;
        if (isFieldTag(tagChar)) return false;
        if (tagStatic >= 0) return c == tagStatic;
        if (tagVirtual >= 0 && c == tagVirtual) return false;
        if (tagSpecial >= 0 && c == tagSpecial) return false;
        return elseMethodOp == Opcodes.INVOKESTATIC;
    }

    public String decodeRaw(long k1, long k2) {
        long x = k1 ^ ((k2 << 48) | k2);
        int idx = (int) (x >>> 46);
        if (idx < 0 || idx >= rawA.length) throw new IndexOutOfBoundsException("idx=" + idx + " len=" + rawA.length);
        if (directClassA[idx] != null) return directClassA[idx];
        if (rawA[idx] == null) throw new NullPointerException("rawA[" + idx + "] is null in " + ownerClass);
        int shift = shiftTable[(int) ((x >>> 42) & 63L)];
        int[] keys = new int[6];
        for (int i = 0; i < 6; i++) {
            int v = (int) ((x >>> (7 * (5 - i))) & 127L) - shift;
            if (v < 0) v += 128;
            keys[i] = v;
        }
        char[] chars = rawA[idx].toCharArray();
        for (int j = 0; j < chars.length; j++) {
            int k = keys[j % 6];
            if (k == 0) break;
            chars[j] = (char) (chars[j] ^ k);
        }
        return new String(chars);
    }

    public String decodeClassName(long encoded) {
        return decodeRaw(encoded, 0L);
    }

    public static String classNameToDesc(String clsName) {
        return switch (clsName) {
            case "boolean" -> "Z";
            case "byte" -> "B";
            case "char" -> "C";
            case "short" -> "S";
            case "int" -> "I";
            case "long" -> "J";
            case "float" -> "F";
            case "double" -> "D";
            case "void" -> "V";
            default -> {
                if (clsName.startsWith("[")) yield clsName.replace('.', '/');
                yield "L" + clsName.replace('.', '/') + ";";
            }
        };
    }

    public ResolvedMember resolve(char tagChar, long k1, long k2, Set<String> interfaceInternalNames) {
        String s = decodeRaw(k1, k2);
        int c = tagChar;
        if (isFieldTag(tagChar)) {
            int p1 = s.indexOf(8);
            int p2 = s.indexOf(8, p1 + 1);
            String owner = decodeClassName(Long.parseLong(s.substring(0, p1), 36)).replace('.', '/');
            String name = s.substring(p1 + 1, p2);
            String typeName = decodeClassName(Long.parseLong(s.substring(p2 + 1), 36));
            String desc = classNameToDesc(typeName);
            int op;
            if (c == tagGetField) op = Opcodes.GETFIELD;
            else if (c == tagPutField) op = Opcodes.PUTFIELD;
            else if (c == tagGetStatic) op = Opcodes.GETSTATIC;
            else op = Opcodes.PUTSTATIC;
            return new ResolvedMember(op, owner, name, desc, true);
        } else {
            int p1 = s.indexOf(8);
            int p2 = s.indexOf(8, p1 + 1);
            String owner = decodeClassName(Long.parseLong(s.substring(0, p1), 36)).replace('.', '/');
            String name = s.substring(p1 + 1, p2);
            List<String> types = new ArrayList<>();
            int pos = p2 + 1;
            while (pos < s.length()) {
                int next = s.indexOf(8, pos);
                if (next < 0) break;
                String tok = s.substring(pos, next);
                types.add(decodeClassName(Long.parseLong(tok, 36)));
                pos = next + 1;
            }
            StringBuilder desc = new StringBuilder("(");
            for (int i = 0; i < types.size() - 1; i++) {
                desc.append(classNameToDesc(types.get(i)));
            }
            desc.append(")").append(classNameToDesc(types.get(types.size() - 1)));
            int op;
            if (tagVirtual >= 0 && c == tagVirtual) {
                op = (interfaceInternalNames != null && interfaceInternalNames.contains(owner))
                        ? Opcodes.INVOKEINTERFACE : Opcodes.INVOKEVIRTUAL;
            } else if (tagStatic >= 0 && c == tagStatic) {
                op = Opcodes.INVOKESTATIC;
            } else if (tagSpecial >= 0 && c == tagSpecial) {
                op = Opcodes.INVOKESPECIAL;
            } else if (elseMethodOp == Opcodes.INVOKEVIRTUAL) {
                op = (interfaceInternalNames != null && interfaceInternalNames.contains(owner))
                        ? Opcodes.INVOKEINTERFACE : Opcodes.INVOKEVIRTUAL;
            } else {
                op = elseMethodOp;
            }
            return new ResolvedMember(op, owner, name, desc.toString(), false);
        }
    }

    // ---- Structural backward key inverter (from WtfKeyBackSolver, generalized for per-class tags!) ----

    private static boolean isValidMemberChar(int c) {
        return c == 8 || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c == '<' || c == '>';
    }

    private static boolean isBase36Char(int c) {
        return c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z');
    }

    public List<Long> solveK2FromIndy(char tag, String indyDesc, long k1,
            Set<String> interfaces, Map<String, ClassNode> allClasses) {
        return solveK2FromIndy(tag, indyDesc, k1, interfaces, allClasses, 2_000_000);
    }

    public List<Long> solveK2FromIndy(char tag, String indyDesc, long k1,
            Set<String> interfaces, Map<String, ClassNode> allClasses, int maxProd) {
        boolean isField = isFieldTag(tag);
        int indyParams = Type.getArgumentTypes(indyDesc).length - 2;
        int expectedDelims;
        if (isField) {
            expectedDelims = 2;
        } else {
            boolean isStatic = isStaticMethodTag(tag);
            int methodParams = isStatic ? indyParams : (indyParams - 1);
            if (methodParams < 0) return List.of();
            expectedDelims = 3 + methodParams;
        }

        List<Long> results = new ArrayList<>();
        int n = rawA.length;

        for (int idx = 0; idx < n; idx++) {
            String enc = rawA[idx];
            if (enc == null || enc.length() < 4) continue;
            char[] raw = enc.toCharArray();
            int len = raw.length;

            int k2Low16 = ((idx >>> 2) ^ (int) (k1 >>> 48)) & 0xFFFF;
            int k2Hi2 = (idx ^ (int) (k1 >>> 46)) & 3;
            int xLow16 = (int) ((k1 ^ k2Low16) & 0xFFFFL);

            for (int shiftIdx = 0; shiftIdx < 64; shiftIdx++) {
                int shift = shiftTable[shiftIdx];
                int key5 = (xLow16 & 127) - shift; if (key5 < 0) key5 += 128;
                int key4 = ((xLow16 >>> 7) & 127) - shift; if (key4 < 0) key4 += 128;
                if (key4 == 0 || key5 == 0) continue;

                boolean laneOk = true;
                int delims45 = 0;
                for (int j = 4; j < len; j += 6) {
                    int ch = raw[j] ^ key4;
                    if (!isValidMemberChar(ch)) { laneOk = false; break; }
                    if (ch == 8) delims45++;
                }
                if (!laneOk || delims45 > expectedDelims) continue;
                for (int j = 5; j < len; j += 6) {
                    int ch = raw[j] ^ key5;
                    if (!isValidMemberChar(ch)) { laneOk = false; break; }
                    if (ch == 8) delims45++;
                }
                if (!laneOk || delims45 > expectedDelims) continue;

                int fixedLow2Of3 = (xLow16 >>> 14) & 3;
                int[] validKeys3 = new int[32];
                int n3 = 0;
                for (int hi5 = 0; hi5 < 32; hi5++) {
                    int xBits = (hi5 << 2) | fixedLow2Of3;
                    int key3 = xBits - shift; if (key3 < 0) key3 += 128;
                    if (key3 == 0) continue;
                    boolean ok = true;
                    for (int j = 3; j < len; j += 6) if (!isValidMemberChar(raw[j] ^ key3)) { ok = false; break; }
                    if (ok) validKeys3[n3++] = xBits;
                }
                if (n3 == 0) continue;

                int[][] valid012 = new int[3][128];
                int[] counts012 = new int[3];
                boolean empty = false;
                for (int lane = 0; lane < 3; lane++) {
                    int cnt = 0;
                    for (int xBits = 0; xBits < 128; xBits++) {
                        int key = xBits - shift; if (key < 0) key += 128;
                        if (key == 0) continue;
                        if (lane == 0 && !isBase36Char(raw[0] ^ key)) continue;
                        boolean ok = true;
                        for (int j = lane; j < len; j += 6) if (!isValidMemberChar(raw[j] ^ key)) { ok = false; break; }
                        if (ok) valid012[lane][cnt++] = xBits;
                    }
                    if (cnt == 0) { empty = true; break; }
                    counts012[lane] = cnt;
                }
                if (empty) continue;

                int b36Pos = isField ? (len - 1) : (len - 2);
                int b36Lane = b36Pos % 6;
                int b36Raw = raw[b36Pos];
                if (b36Lane == 4 && !isBase36Char(b36Raw ^ key4)) continue;
                if (b36Lane == 5 && !isBase36Char(b36Raw ^ key5)) continue;
                if (b36Lane == 3) {
                    int nn = 0;
                    for (int t = 0; t < n3; t++) {
                        int k = validKeys3[t] - shift; if (k < 0) k += 128;
                        if (isBase36Char(b36Raw ^ k)) validKeys3[nn++] = validKeys3[t];
                    }
                    n3 = nn; if (n3 == 0) continue;
                } else if (b36Lane < 3) {
                    int nn = 0;
                    for (int t = 0; t < counts012[b36Lane]; t++) {
                        int k = valid012[b36Lane][t] - shift; if (k < 0) k += 128;
                        if (isBase36Char(b36Raw ^ k)) valid012[b36Lane][nn++] = valid012[b36Lane][t];
                    }
                    counts012[b36Lane] = nn; if (nn == 0) continue;
                }

                if (!isField) {
                    int lastLane = (len - 1) % 6;
                    int lastRaw = raw[len - 1];
                    if (lastLane == 4 && (lastRaw ^ key4) != 8) continue;
                    if (lastLane == 5 && (lastRaw ^ key5) != 8) continue;
                    if (lastLane == 3) {
                        int nn = 0;
                        for (int t = 0; t < n3; t++) {
                            int k = validKeys3[t] - shift; if (k < 0) k += 128;
                            if ((lastRaw ^ k) == 8) validKeys3[nn++] = validKeys3[t];
                        }
                        n3 = nn; if (n3 == 0) continue;
                    } else if (lastLane < 3) {
                        int nn = 0;
                        for (int t = 0; t < counts012[lastLane]; t++) {
                            int k = valid012[lastLane][t] - shift; if (k < 0) k += 128;
                            if ((lastRaw ^ k) == 8) valid012[lastLane][nn++] = valid012[lastLane][t];
                        }
                        counts012[lastLane] = nn; if (nn == 0) continue;
                    }
                }

                long prod = (long) counts012[0] * counts012[1] * counts012[2] * n3;
                if (prod > maxProd) continue;

                long xBase = ((long) idx << 46) | ((long) shiftIdx << 42) | (xLow16 & 0x3FFFL);
                for (int i0 = 0; i0 < counts012[0]; i0++) {
                    int xb0 = valid012[0][i0]; int k0 = xb0 - shift; if (k0 < 0) k0 += 128;
                    for (int i1 = 0; i1 < counts012[1]; i1++) {
                        int xb1 = valid012[1][i1]; int k1c = xb1 - shift; if (k1c < 0) k1c += 128;
                        for (int i2 = 0; i2 < counts012[2]; i2++) {
                            int xb2 = valid012[2][i2]; int k2c = xb2 - shift; if (k2c < 0) k2c += 128;
                            for (int i3 = 0; i3 < n3; i3++) {
                                int xb3 = validKeys3[i3]; int k3c = xb3 - shift; if (k3c < 0) k3c += 128;
                                int[] ks = {k0, k1c, k2c, k3c, key4, key5};
                                int delims = 0;
                                for (int j = 0; j < len; j++) if ((raw[j] ^ ks[j % 6]) == 8) delims++;
                                if (delims != expectedDelims) continue;

                                long xFull = xBase | ((long) xb0 << 35) | ((long) xb1 << 28) | ((long) xb2 << 21) | ((long) xb3 << 14);
                                long k2Cand = (xFull ^ k1) & 0x0000FFFFFFFFFFFFL;
                                if (((int) k2Cand & 0xFFFF) != k2Low16) continue;
                                if ((int) ((k2Cand >>> 46) & 3L) != k2Hi2) continue;

                                try {
                                    ResolvedMember rm = resolve(tag, k1, k2Cand, interfaces);
                                    if (verifyMember(rm, tag, indyDesc, allClasses)) {
                                        results.add(k2Cand);
                                    }
                                } catch (Exception ignored) {}
                            }
                        }
                    }
                }
            }
        }
        return results;
    }

    private boolean verifyMember(ResolvedMember rm, char tag, String indyDesc, Map<String, ClassNode> allClasses) {
        if (rm.owner.isEmpty() || rm.name.isEmpty() || rm.desc.isEmpty()) return false;
        for (int i = 0; i < rm.owner.length(); i++) {
            char c = rm.owner.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '/' || c == '_' || c == '$' || c == '[' || c == ';')) return false;
        }
        for (int i = 0; i < rm.name.length(); i++) {
            char c = rm.name.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_' || c == '$' || c == '<' || c == '>')) return false;
        }
        Type indyRet = Type.getReturnType(indyDesc);
        Type memRet = rm.isField
                ? ((tag == tagPutField || tag == tagPutStatic) ? Type.VOID_TYPE : Type.getType(rm.desc))
                : Type.getReturnType(rm.desc);
        if (indyRet.getSort() != memRet.getSort()) {
            if (!(indyRet.getSort() == Type.OBJECT && (memRet.getSort() == Type.OBJECT || memRet.getSort() == Type.ARRAY))) {
                return false;
            }
        }
        ClassNode ownerNode = allClasses.get(rm.owner);
        if (ownerNode != null) {
            return memberExistsInHierarchy(rm.owner, rm.name, rm.desc, rm.isField, allClasses, new HashSet<>());
        }
        return isValidExternalInternalName(rm.owner);
    }

    private static boolean isValidExternalInternalName(String owner) {
        if (owner == null || owner.isEmpty()) return false;
        if (owner.charAt(0) == '[') {
            try {
                Type.getType(owner);
                return true;
            } catch (Exception e) {
                return false;
            }
        }
        if (owner.startsWith("/") || owner.endsWith("/") || owner.contains("//")) return false;
        int segStart = 0;
        for (int i = 0; i < owner.length(); i++) {
            char c = owner.charAt(i);
            if (c == '/') {
                if (i == segStart) return false;
                segStart = i + 1;
            } else if (!(Character.isLetterOrDigit(c) || c == '_' || c == '$')) {
                return false;
            }
        }
        return segStart < owner.length();
    }

    private static boolean memberExistsInHierarchy(String owner, String name, String desc, boolean isField,
            Map<String, ClassNode> allClasses, Set<String> vis) {
        if (owner == null || !vis.add(owner)) return false;
        ClassNode cn = allClasses.get(owner);
        if (cn == null) return true;
        if (isField) {
            for (FieldNode f : cn.fields) if (f.name.equals(name) && f.desc.equals(desc)) return true;
        } else {
            for (MethodNode m : cn.methods) if (m.name.equals(name) && m.desc.equals(desc)) return true;
        }
        if (memberExistsInHierarchy(cn.superName, name, desc, isField, allClasses, vis)) return true;
        if (cn.interfaces != null) {
            for (String itf : cn.interfaces) {
                if (memberExistsInHierarchy(itf, name, desc, isField, allClasses, vis)) return true;
            }
        }
        return false;
    }
}
