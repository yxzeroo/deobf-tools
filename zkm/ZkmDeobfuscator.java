import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/**
 * Pure static ZKM Deobfuscator & Key Solver for ZKM-obfuscated JARs.
 * Handles:
 *   1. Auto-detected ZKM LongKey bit-permutation engine + optional JNIC call sites.
 *   2. Per-class DES/CBC/PKCS5Padding string decryption (<clinit> direct + (IJ)String indy).
 *   3. Per-class DES/CBC/NoPadding int & long decryption (<clinit> long[] + (IJ)I & (IJ)J indy).
 *   4. Per-class LocalIndyDecoder member-hiding invokedynamic (a()V + a(JJ)I + MethodHandle a(...)).
 *   5. Interprocedural forward propagation + iterative backward key inversion (primitive & Object[] args).
 */
public class ZkmDeobfuscator {

    public enum BsmKind { STRING, INT, LONG, MEMBER }

    public static final class NumTableInfo {
        public final String arrayFieldName;
        public final long[] table;
        public final int slotXor;
        public final boolean isLong; // false -> (IJ)I, true -> (IJ)J
        public final String helperMethodKey; // name+desc of (IJ)I or (IJ)J

        public NumTableInfo(String arrayFieldName, long[] table, int slotXor, boolean isLong, String helperMethodKey) {
            this.arrayFieldName = arrayFieldName;
            this.table = table;
            this.slotXor = slotXor;
            this.isLong = isLong;
            this.helperMethodKey = helperMethodKey;
        }
    }

    public static final class ClassDesInfo {
        public String keyFieldName;
        public long classKey;
        public String[] encryptedArray;
        public int slotXor;
        public boolean hasAij;
        public String strHelperKey; // name+desc of (IJ)String
        public List<String> clinitDirectStrings;
        public NumTableInfo intTable;
        public NumTableInfo longTable;
        public final Map<String, BsmKind> bsmKinds = new HashMap<>(); // bsmName+bsmDesc -> BsmKind
        public final Set<String> numArrayFields = new HashSet<>();    // [J fields from DES/CBC/NoPadding
        public final Set<String> zkmCacheFields = new HashSet<>();    // [String, Map, [Integer, [Long, [Object, etc.
    }

    // ---- Constant / Symbolic Lattice for ASM Analyzer ----
    public static final class ConstVal implements Value {
        public static final ConstVal UNINIT = new ConstVal(1, Kind.UNINIT, 0L, 0, 0, null, null, null, false);
        public static final ConstVal TOP1 = new ConstVal(1, Kind.TOP, 0L, 0, 0, null, null, null, false);
        public static final ConstVal TOP2 = new ConstVal(2, Kind.TOP, 0L, 0, 0, null, null, null, false);

        public enum Kind {
            UNINIT, TOP, CONST, STR_CONST, INT_SET, SYM_LONG, SYM_SLICE,
            BOXED_CONST, BOXED_SYM_LONG, BOXED_SYM_SLICE, OBJ_ARRAY
        }

        public final int size;
        public final Kind kind;
        public final long val;
        public final int shLeft;
        public final int shRight;
        public final int[] intSet;
        public final String strVal;
        public final ConstVal[] arr;
        public final boolean mutable;

        ConstVal(int size, Kind kind, long val, int shLeft, int shRight, int[] intSet, String strVal, ConstVal[] arr, boolean mutable) {
            this.size = size; this.kind = kind; this.val = val;
            this.shLeft = shLeft; this.shRight = shRight; this.intSet = intSet; this.strVal = strVal;
            this.arr = arr; this.mutable = mutable;
        }

        public boolean isConst() { return kind == Kind.CONST; }
        public boolean isStrConst() { return kind == Kind.STR_CONST; }
        public boolean isSymLong() { return kind == Kind.SYM_LONG; }
        public boolean isSymSlice() { return kind == Kind.SYM_SLICE; }
        public boolean isBoxedConst() { return kind == Kind.BOXED_CONST; }
        public boolean isObjArray() { return kind == Kind.OBJ_ARRAY; }

        public static ConstVal ofInt(int v) { return new ConstVal(1, Kind.CONST, v, 0, 0, null, null, null, false); }
        public static ConstVal ofLong(long v) { return new ConstVal(2, Kind.CONST, v, 0, 0, null, null, null, false); }
        public static ConstVal ofString(String s) { return new ConstVal(1, Kind.STR_CONST, 0L, 0, 0, null, s, null, false); }
        public static ConstVal symLong(long xorMask) { return new ConstVal(2, Kind.SYM_LONG, xorMask, 0, 0, null, null, null, false); }
        public static ConstVal symSlice(int size, long xorMask, int shL, int shR) {
            return new ConstVal(size, Kind.SYM_SLICE, xorMask, shL, shR, null, null, null, false);
        }
        public static ConstVal ofBoxedLong(long v) { return new ConstVal(1, Kind.BOXED_CONST, v, 2, 0, null, null, null, false); }
        public static ConstVal ofBoxedInt(int v) { return new ConstVal(1, Kind.BOXED_CONST, v, 1, 0, null, null, null, false); }
        public static ConstVal ofBoxedSymLong(long xorMask) { return new ConstVal(1, Kind.BOXED_SYM_LONG, xorMask, 0, 0, null, null, null, false); }
        public static ConstVal ofBoxedSymSlice(long xorMask, int shL, int shR) {
            return new ConstVal(1, Kind.BOXED_SYM_SLICE, xorMask, shL, shR, null, null, null, false);
        }
        public static ConstVal ofObjArray(ConstVal[] a, boolean mutable) {
            return new ConstVal(1, Kind.OBJ_ARRAY, 0L, 0, 0, null, null, a, mutable);
        }
        public static ConstVal top(int size) { return size == 2 ? TOP2 : TOP1; }

        @Override public int getSize() { return size; }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ConstVal c)) return false;
            return size == c.size && kind == c.kind && val == c.val
                    && shLeft == c.shLeft && shRight == c.shRight
                    && Arrays.equals(intSet, c.intSet) && Objects.equals(strVal, c.strVal)
                    && Arrays.equals(arr, c.arr);
        }
        @Override public int hashCode() {
            return Objects.hash(size, kind, val, shLeft, shRight, Arrays.hashCode(intSet), strVal, Arrays.hashCode(arr));
        }
    }

    public static class ConstInterpreter extends Interpreter<ConstVal> {
        public final Map<String, Long> classKeyFields;
        public final Map<Integer, ConstVal> paramOverrides;
        public final ClassDesInfo curDes; // optional: lets us fold INT/LONG indy results right during analysis!

        public ConstInterpreter(Map<String, Long> classKeyFields, Map<Integer, ConstVal> paramOverrides, ClassDesInfo curDes) {
            super(Opcodes.ASM9);
            this.classKeyFields = classKeyFields;
            this.paramOverrides = paramOverrides;
            this.curDes = curDes;
        }

        @Override public ConstVal newValue(Type type) {
            if (type == null) return ConstVal.UNINIT;
            if (type == Type.VOID_TYPE) return null;
            return ConstVal.top(type.getSize());
        }

        @Override public ConstVal newParameterValue(boolean isInstanceMethod, int local, Type type) {
            if (paramOverrides != null && paramOverrides.containsKey(local)) return paramOverrides.get(local);
            return newValue(type);
        }

        @Override public ConstVal newOperation(AbstractInsnNode insn) {
            int op = insn.getOpcode();
            Integer iv = ZkmLongKeyEngine.getIntConst(insn);
            if (iv != null) return ConstVal.ofInt(iv);
            return switch (op) {
                case Opcodes.LCONST_0 -> ConstVal.ofLong(0L);
                case Opcodes.LCONST_1 -> ConstVal.ofLong(1L);
                case Opcodes.DCONST_0, Opcodes.DCONST_1 -> ConstVal.TOP2;
                case Opcodes.LDC -> {
                    Object c = ((LdcInsnNode) insn).cst;
                    if (c instanceof Long lv) yield ConstVal.ofLong(lv);
                    if (c instanceof Integer i) yield ConstVal.ofInt(i);
                    if (c instanceof String s) yield ConstVal.ofString(s);
                    if (c instanceof Double) yield ConstVal.TOP2;
                    yield ConstVal.TOP1;
                }
                case Opcodes.GETSTATIC -> {
                    FieldInsnNode fi = (FieldInsnNode) insn;
                    if (fi.desc.equals("J")) {
                        Long kv = classKeyFields.get(fi.owner + "." + fi.name);
                        if (kv != null) yield ConstVal.ofLong(kv);
                    }
                    yield newValue(Type.getType(fi.desc));
                }
                default -> ConstVal.TOP1;
            };
        }

        @Override public ConstVal copyOperation(AbstractInsnNode insn, ConstVal value) {
            return value;
        }

        @Override public ConstVal unaryOperation(AbstractInsnNode insn, ConstVal v) {
            int op = insn.getOpcode();
            return switch (op) {
                case Opcodes.INEG -> v.isConst() ? ConstVal.ofInt(-(int) v.val) : ConstVal.TOP1;
                case Opcodes.LNEG -> v.isConst() ? ConstVal.ofLong(-v.val) : ConstVal.TOP2;
                case Opcodes.IINC -> v.isConst() ? ConstVal.ofInt((int) v.val + ((IincInsnNode) insn).incr) : ConstVal.TOP1;
                case Opcodes.I2L -> v.isConst() ? ConstVal.ofLong((long) (int) v.val)
                        : (v.isSymSlice() ? ConstVal.symSlice(2, v.val, v.shLeft, v.shRight) : ConstVal.TOP2);
                case Opcodes.L2I -> v.isConst() ? ConstVal.ofInt((int) v.val)
                        : (v.isSymSlice() ? ConstVal.symSlice(1, v.val, v.shLeft, v.shRight)
                        : (v.isSymLong() ? ConstVal.symSlice(1, v.val, 32, 32) : ConstVal.TOP1));
                case Opcodes.I2B -> v.isConst() ? ConstVal.ofInt((byte) v.val) : (v.isSymSlice() ? v : ConstVal.TOP1);
                case Opcodes.I2C -> v.isConst() ? ConstVal.ofInt((char) v.val) : (v.isSymSlice() ? v : ConstVal.TOP1);
                case Opcodes.I2S -> v.isConst() ? ConstVal.ofInt((short) v.val) : (v.isSymSlice() ? v : ConstVal.TOP1);
                case Opcodes.CHECKCAST -> (v.kind == ConstVal.Kind.BOXED_CONST
                        || v.kind == ConstVal.Kind.BOXED_SYM_LONG
                        || v.kind == ConstVal.Kind.BOXED_SYM_SLICE
                        || v.kind == ConstVal.Kind.OBJ_ARRAY) ? v : ConstVal.TOP1;
                case Opcodes.ANEWARRAY -> {
                    TypeInsnNode ti = (TypeInsnNode) insn;
                    if ("java/lang/Object".equals(ti.desc) && v.isConst() && v.val >= 0 && v.val <= 64) {
                        ConstVal[] arr = new ConstVal[(int) v.val];
                        Arrays.fill(arr, ConstVal.UNINIT);
                        yield ConstVal.ofObjArray(arr, true);
                    }
                    yield ConstVal.TOP1;
                }
                case Opcodes.DNEG, Opcodes.I2D, Opcodes.F2D, Opcodes.L2D, Opcodes.F2L, Opcodes.D2L -> ConstVal.TOP2;
                case Opcodes.GETFIELD -> newValue(Type.getType(((FieldInsnNode) insn).desc));
                case Opcodes.IFEQ, Opcodes.IFNE, Opcodes.IFLT, Opcodes.IFGE, Opcodes.IFGT, Opcodes.IFLE,
                     Opcodes.TABLESWITCH, Opcodes.LOOKUPSWITCH, Opcodes.IRETURN, Opcodes.LRETURN,
                     Opcodes.FRETURN, Opcodes.DRETURN, Opcodes.ARETURN, Opcodes.PUTSTATIC,
                     Opcodes.ATHROW, Opcodes.MONITORENTER, Opcodes.MONITOREXIT, Opcodes.IFNULL, Opcodes.IFNONNULL -> null;
                default -> ConstVal.TOP1;
            };
        }

        @Override public ConstVal binaryOperation(AbstractInsnNode insn, ConstVal v1, ConstVal v2) {
            int op = insn.getOpcode();
            switch (op) {
                case Opcodes.LALOAD, Opcodes.DALOAD: return ConstVal.TOP2;
                case Opcodes.AALOAD:
                    if (v1.isObjArray() && v2.isConst() && v2.val >= 0 && v2.val < v1.arr.length) {
                        ConstVal elem = v1.arr[(int) v2.val];
                        return (elem != null && elem != ConstVal.UNINIT) ? elem : ConstVal.TOP1;
                    }
                    return ConstVal.TOP1;
                case Opcodes.IALOAD, Opcodes.FALOAD, Opcodes.BALOAD, Opcodes.CALOAD, Opcodes.SALOAD: return ConstVal.TOP1;
                case Opcodes.IADD: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val + (int) v2.val) : ConstVal.TOP1;
                case Opcodes.ISUB: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val - (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IMUL: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val * (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IDIV: return (v1.isConst() && v2.isConst() && (int) v2.val != 0) ? ConstVal.ofInt((int) v1.val / (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IREM: return (v1.isConst() && v2.isConst() && (int) v2.val != 0) ? ConstVal.ofInt((int) v1.val % (int) v2.val) : ConstVal.TOP1;
                case Opcodes.ISHL: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val << (int) v2.val) : ConstVal.TOP1;
                case Opcodes.ISHR: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val >> (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IUSHR: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val >>> (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IAND: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val & (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IOR: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val | (int) v2.val) : ConstVal.TOP1;
                case Opcodes.IXOR: return (v1.isConst() && v2.isConst()) ? ConstVal.ofInt((int) v1.val ^ (int) v2.val) : ConstVal.TOP1;
                case Opcodes.LADD: return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val + v2.val) : ConstVal.TOP2;
                case Opcodes.LSUB: return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val - v2.val) : ConstVal.TOP2;
                case Opcodes.LMUL: return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val * v2.val) : ConstVal.TOP2;
                case Opcodes.LDIV: return (v1.isConst() && v2.isConst() && v2.val != 0L) ? ConstVal.ofLong(v1.val / v2.val) : ConstVal.TOP2;
                case Opcodes.LREM: return (v1.isConst() && v2.isConst() && v2.val != 0L) ? ConstVal.ofLong(v1.val % v2.val) : ConstVal.TOP2;
                case Opcodes.LSHL:
                    if (v1.isConst() && v2.isConst()) return ConstVal.ofLong(v1.val << (int) v2.val);
                    if (v1.isSymLong() && v2.isConst()) return ConstVal.symSlice(2, v1.val, (int) v2.val & 63, 0);
                    return ConstVal.TOP2;
                case Opcodes.LSHR:
                    return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val >> (int) v2.val) : ConstVal.TOP2;
                case Opcodes.LUSHR:
                    if (v1.isConst() && v2.isConst()) return ConstVal.ofLong(v1.val >>> (int) v2.val);
                    if (v1.isSymLong() && v2.isConst()) return ConstVal.symSlice(2, v1.val, 0, (int) v2.val & 63);
                    if (v1.isSymSlice() && v2.isConst()) return ConstVal.symSlice(2, v1.val, v1.shLeft, v1.shRight + ((int) v2.val & 63));
                    return ConstVal.TOP2;
                case Opcodes.LAND: return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val & v2.val) : ConstVal.TOP2;
                case Opcodes.LOR: return (v1.isConst() && v2.isConst()) ? ConstVal.ofLong(v1.val | v2.val) : ConstVal.TOP2;
                case Opcodes.LXOR:
                    if (v1.isConst() && v2.isConst()) return ConstVal.ofLong(v1.val ^ v2.val);
                    if (v1.isSymLong() && v2.isConst()) return ConstVal.symLong(v1.val ^ v2.val);
                    if (v2.isSymLong() && v1.isConst()) return ConstVal.symLong(v2.val ^ v1.val);
                    return ConstVal.TOP2;
                case Opcodes.LCMP:
                    if (v1.isConst() && v2.isConst()) return ConstVal.ofInt(Long.compare(v1.val, v2.val));
                    if (v1.isSymLong() && v2.isConst() && v2.val == 0L) return ConstVal.ofInt(1);
                    return ConstVal.TOP1;
                case Opcodes.DADD, Opcodes.DSUB, Opcodes.DMUL, Opcodes.DDIV, Opcodes.DREM: return ConstVal.TOP2;
                case Opcodes.FADD, Opcodes.FSUB, Opcodes.FMUL, Opcodes.FDIV, Opcodes.FREM,
                     Opcodes.FCMPL, Opcodes.FCMPG, Opcodes.DCMPL, Opcodes.DCMPG: return ConstVal.TOP1;
                default: return null;
            }
        }

        @Override public ConstVal ternaryOperation(AbstractInsnNode insn, ConstVal v1, ConstVal v2, ConstVal v3) {
            if (insn.getOpcode() == Opcodes.AASTORE && v1.isObjArray() && v1.mutable
                    && v2.isConst() && v2.val >= 0 && v2.val < v1.arr.length) {
                int idx = (int) v2.val;
                v1.arr[idx] = (v1.arr[idx] == ConstVal.UNINIT) ? v3 : merge(v1.arr[idx], v3);
            }
            return null;
        }

        @Override public ConstVal naryOperation(AbstractInsnNode insn, List<? extends ConstVal> values) {
            if (insn instanceof MethodInsnNode mi) {
                if (mi.owner.equals("java/lang/String") && mi.name.equals("hashCode") && mi.desc.equals("()I")
                        && values.size() == 1 && values.get(0).isStrConst()) {
                    return ConstVal.ofInt(values.get(0).strVal.hashCode());
                }
                if (mi.owner.equals("java/lang/Long") && mi.name.equals("valueOf") && mi.desc.equals("(J)Ljava/lang/Long;") && values.size() == 1) {
                    ConstVal v = values.get(0);
                    if (v.isConst()) return ConstVal.ofBoxedLong(v.val);
                    if (v.isSymLong()) return ConstVal.ofBoxedSymLong(v.val);
                    if (v.isSymSlice()) return ConstVal.ofBoxedSymSlice(v.val, v.shLeft, v.shRight);
                }
                if ((mi.owner.equals("java/lang/Integer") && mi.name.equals("valueOf") && mi.desc.equals("(I)Ljava/lang/Integer;"))
                        || (mi.owner.equals("java/lang/Short") && mi.name.equals("valueOf") && mi.desc.equals("(S)Ljava/lang/Short;"))
                        || (mi.owner.equals("java/lang/Character") && mi.name.equals("valueOf") && mi.desc.equals("(C)Ljava/lang/Character;"))
                        || (mi.owner.equals("java/lang/Byte") && mi.name.equals("valueOf") && mi.desc.equals("(B)Ljava/lang/Byte;"))) {
                    if (values.size() == 1) {
                        ConstVal v = values.get(0);
                        if (v.isConst()) return ConstVal.ofBoxedInt((int) v.val);
                        if (v.isSymSlice()) return ConstVal.ofBoxedSymSlice(v.val, v.shLeft, v.shRight);
                    }
                }
                if (mi.owner.equals("java/lang/Long") && mi.name.equals("longValue") && mi.desc.equals("()J") && values.size() == 1) {
                    ConstVal v = values.get(0);
                    if (v.kind == ConstVal.Kind.BOXED_CONST) return ConstVal.ofLong(v.val);
                    if (v.kind == ConstVal.Kind.BOXED_SYM_LONG) return ConstVal.symLong(v.val);
                    if (v.kind == ConstVal.Kind.BOXED_SYM_SLICE) return ConstVal.symSlice(2, v.val, v.shLeft, v.shRight);
                }
                if (((mi.owner.equals("java/lang/Integer") && mi.name.equals("intValue") && mi.desc.equals("()I"))
                        || (mi.owner.equals("java/lang/Short") && mi.name.equals("shortValue") && mi.desc.equals("()S"))
                        || (mi.owner.equals("java/lang/Character") && mi.name.equals("charValue") && mi.desc.equals("()C"))
                        || (mi.owner.equals("java/lang/Byte") && mi.name.equals("byteValue") && mi.desc.equals("()B")))
                        && values.size() == 1) {
                    ConstVal v = values.get(0);
                    if (v.kind == ConstVal.Kind.BOXED_CONST) return ConstVal.ofInt((int) v.val);
                    if (v.kind == ConstVal.Kind.BOXED_SYM_SLICE) return ConstVal.symSlice(1, v.val, v.shLeft, v.shRight);
                }
                return newValue(Type.getReturnType(mi.desc));
            }
            if (insn instanceof InvokeDynamicInsnNode indy) {
                // Fold STRING / INT / LONG DES indys directly into ConstVal when their args are constant!
                if (curDes != null && values.size() == 2 && values.get(0).isConst() && values.get(1).isConst()) {
                    BsmKind kind = curDes.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
                    if (kind == BsmKind.STRING && curDes.hasAij) {
                        int slot = ((int) values.get(0).val ^ (int) (values.get(1).val & 32767L)) ^ curDes.slotXor;
                        if (slot >= 0 && slot < curDes.encryptedArray.length) {
                            try {
                                return ConstVal.ofString(ZkmDesHelper.decryptString(curDes.encryptedArray[slot], values.get(1).val));
                            } catch (Exception ignored) {}
                        }
                    } else if (kind == BsmKind.INT && curDes.intTable != null) {
                        int slot = ((int) values.get(0).val ^ (int) (values.get(1).val & 32767L)) ^ curDes.intTable.slotXor;
                        if (slot >= 0 && slot < curDes.intTable.table.length) {
                            try {
                                int iv = (int) ZkmDesHelper.decryptLongNoPadding(curDes.intTable.table[slot], values.get(1).val);
                                return ConstVal.ofInt(iv);
                            } catch (Exception ignored) {}
                        }
                    } else if (kind == BsmKind.LONG && curDes.longTable != null) {
                        int slot = ((int) values.get(0).val ^ (int) (values.get(1).val & 32767L)) ^ curDes.longTable.slotXor;
                        if (slot >= 0 && slot < curDes.longTable.table.length) {
                            try {
                                long lv = ZkmDesHelper.decryptLongNoPadding(curDes.longTable.table[slot], values.get(1).val);
                                return ConstVal.ofLong(lv);
                            } catch (Exception ignored) {}
                        }
                    }
                }
                return newValue(Type.getReturnType(indy.desc));
            }
            return ConstVal.TOP1;
        }

        @Override public void returnOperation(AbstractInsnNode insn, ConstVal value, ConstVal expected) {}

        @Override public ConstVal merge(ConstVal v1, ConstVal v2) {
            if (v1.equals(v2)) return v1;
            if (v1 == ConstVal.UNINIT) return v2;
            if (v2 == ConstVal.UNINIT) return v1;
            if (v1.isObjArray() && v2.isObjArray() && v1.arr.length == v2.arr.length) {
                ConstVal[] merged = new ConstVal[v1.arr.length];
                boolean sameAsV1 = true;
                for (int i = 0; i < merged.length; i++) {
                    merged[i] = merge(v1.arr[i], v2.arr[i]);
                    if (!merged[i].equals(v1.arr[i])) sameAsV1 = false;
                }
                if (sameAsV1) return v1;
                return ConstVal.ofObjArray(merged, v1.mutable || v2.mutable);
            }
            if (v1.size == 1 && v2.size == 1
                    && (v1.kind == ConstVal.Kind.CONST || v1.kind == ConstVal.Kind.INT_SET)
                    && (v2.kind == ConstVal.Kind.CONST || v2.kind == ConstVal.Kind.INT_SET)) {
                TreeSet<Integer> s = new TreeSet<>();
                if (v1.kind == ConstVal.Kind.CONST) s.add((int) v1.val); else for (int x : v1.intSet) s.add(x);
                if (v2.kind == ConstVal.Kind.CONST) s.add((int) v2.val); else for (int x : v2.intSet) s.add(x);
                if (s.size() <= 16) {
                    int[] arr = new int[s.size()];
                    int k = 0; for (int x : s) arr[k++] = x;
                    return new ConstVal(1, ConstVal.Kind.INT_SET, 0L, 0, 0, arr, null, null, false);
                }
            }
            return ConstVal.top(Math.max(v1.size, v2.size));
        }
    }

    public static final class MethodKey {
        public final String owner, name, desc;
        public MethodKey(String o, String n, String d) { owner = o; name = n; desc = d; }
        @Override public boolean equals(Object o) {
            return o instanceof MethodKey m && owner.equals(m.owner) && name.equals(m.name) && desc.equals(m.desc);
        }
        @Override public int hashCode() { return Objects.hash(owner, name, desc); }
        @Override public String toString() { return owner + "." + name + desc; }
    }

    public static final class ParamState {
        public final Map<Integer, Long> consts = new HashMap<>();
        public final Set<Integer> tops = new HashSet<>();
        public final Map<Integer, Long> objArrConsts = new HashMap<>();
        public final Set<Integer> objArrTops = new HashSet<>();

        public boolean forceConst(int slot, long val) {
            tops.remove(slot);
            Long prev = consts.put(slot, val);
            return prev == null || prev.longValue() != val;
        }
        public boolean forceObjArrConst(int idx, long val) {
            objArrTops.remove(idx);
            Long prev = objArrConsts.put(idx, val);
            return prev == null || prev.longValue() != val;
        }
        public boolean mergeConst(int slot, long val) {
            if (tops.contains(slot)) return false;
            Long prev = consts.get(slot);
            if (prev == null) { consts.put(slot, val); return true; }
            if (prev.longValue() != val) { consts.remove(slot); tops.add(slot); return true; }
            return false;
        }
        public boolean mergeObjArrConst(int idx, long val) {
            if (objArrTops.contains(idx)) return false;
            Long prev = objArrConsts.get(idx);
            if (prev == null) { objArrConsts.put(idx, val); return true; }
            if (prev.longValue() != val) { objArrConsts.remove(idx); objArrTops.add(idx); return true; }
            return false;
        }
        public boolean merge(int slot, ConstVal val) {
            return (val != null && val.isConst()) && mergeConst(slot, val.val);
        }
        public boolean mergeObjArr(ConstVal arrVal) {
            if (arrVal == null || !arrVal.isObjArray()) return false;
            boolean changed = false;
            for (int i = 0; i < arrVal.arr.length; i++) {
                ConstVal ev = arrVal.arr[i];
                if (ev != null && ev.isBoxedConst()) {
                    if (mergeObjArrConst(i, ev.val)) changed = true;
                }
            }
            return changed;
        }
        public Map<Integer, ConstVal> asOverrides(MethodNode mn) {
            if (consts.isEmpty() && objArrConsts.isEmpty()) return Map.of();
            Map<Integer, ConstVal> out = new HashMap<>();
            boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
            int slot = isStatic ? 0 : 1;
            for (Type t : Type.getArgumentTypes(mn.desc)) {
                if (t.getDescriptor().equals("[Ljava/lang/Object;") && !objArrConsts.isEmpty()) {
                    int maxIdx = 0;
                    for (int k : objArrConsts.keySet()) if (k >= maxIdx) maxIdx = k + 1;
                    ConstVal[] arr = new ConstVal[Math.max(maxIdx, 32)];
                    Arrays.fill(arr, ConstVal.TOP1);
                    for (Map.Entry<Integer, Long> e : objArrConsts.entrySet()) {
                        if (e.getKey() >= 0 && e.getKey() < arr.length) {
                            arr[e.getKey()] = ConstVal.ofBoxedLong(e.getValue());
                        }
                    }
                    out.put(slot, ConstVal.ofObjArray(arr, false));
                } else {
                    Long v = consts.get(slot);
                    if (v != null) {
                        if (t.getSort() == Type.LONG) out.put(slot, ConstVal.ofLong(v));
                        else if (t.getSort() >= Type.BOOLEAN && t.getSort() <= Type.INT) out.put(slot, ConstVal.ofInt((int) v.longValue()));
                    }
                }
                slot += t.getSize();
            }
            return out;
        }
    }

    public static final class KeyPrologue {
        public final List<Integer> paramSlots;
        public final List<Integer> bitWidths;
        public final List<Integer> bitOffsets;
        public final boolean xorsClassKey;
        public final int ctxLocalSlot;
        public final boolean isObjArray; // true => paramSlots holds Object[] indices instead of local slots!
        public final Set<Integer> localKeySlots; // actual JVM local variable slots holding unpacked/raw key parts

        KeyPrologue(List<Integer> paramSlots, List<Integer> bitWidths, List<Integer> bitOffsets, boolean xorsClassKey, int ctxLocalSlot) {
            this(paramSlots, bitWidths, bitOffsets, xorsClassKey, ctxLocalSlot, false, new HashSet<>(paramSlots));
        }

        KeyPrologue(List<Integer> paramSlots, List<Integer> bitWidths, List<Integer> bitOffsets, boolean xorsClassKey, int ctxLocalSlot, boolean isObjArray) {
            this(paramSlots, bitWidths, bitOffsets, xorsClassKey, ctxLocalSlot, isObjArray, isObjArray ? Set.of() : new HashSet<>(paramSlots));
        }

        KeyPrologue(List<Integer> paramSlots, List<Integer> bitWidths, List<Integer> bitOffsets, boolean xorsClassKey, int ctxLocalSlot, boolean isObjArray, Set<Integer> localKeySlots) {
            this.paramSlots = paramSlots; this.bitWidths = bitWidths; this.bitOffsets = bitOffsets;
            this.xorsClassKey = xorsClassKey; this.ctxLocalSlot = ctxLocalSlot; this.isObjArray = isObjArray;
            this.localKeySlots = localKeySlots;
        }
    }

    public static final class Config {
        public final String zkmNode, zkmTable, zkmIface;
        public final Set<String> zkmRuntime;
        public final List<String> targetPrefixes;
        public final Set<String> targetExact;
        public final String extraLongKeySitesTsv;
        public final String liveDumpKeysTsv;
        public final String libsJar; // optional classpath JAR for interface/superclass info

        public Config(String node, String table, String iface, List<String> prefixes, Set<String> exact,
                String extraSites, String liveKeys, String libsJar) {
            this.zkmNode = node; this.zkmTable = table; this.zkmIface = iface;
            Set<String> rt = new HashSet<>();
            if (node != null) rt.add(node);
            if (table != null) rt.add(table);
            if (iface != null) rt.add(iface);
            this.zkmRuntime = Collections.unmodifiableSet(rt);
            this.targetPrefixes = prefixes; this.targetExact = exact;
            this.extraLongKeySitesTsv = extraSites; this.liveDumpKeysTsv = liveKeys;
            this.libsJar = libsJar;
        }

        public boolean isTarget(String name) {
            if (zkmRuntime.contains(name)) return false;
            if (targetExact.contains(name)) return true;
            for (String p : targetPrefixes) if (name.startsWith(p)) return true;
            return false;
        }
    }

    public static final class SolveResult {
        public final Config cfg;
        public final Map<String, ClassNode> allClasses;
        public final List<ClassNode> obfClasses;
        public final Set<String> jnicClasses;
        public final Set<String> interfaces;
        public final Map<String, List<String>> subTypes;
        public final Map<String, List<String>> superTypes;
        public final Map<String, Long> solvedKeys;
        public final Map<String, Long> classKeyFields;
        public final Map<String, Long> classKeyByClass;
        public final Map<String, ClassDesInfo> desInfos;
        public final Map<String, LocalIndyDecoder> indyDecoders;
        public final Map<MethodKey, ParamState> paramStates;

        SolveResult(Config cfg, Map<String, ClassNode> allClasses, List<ClassNode> obfClasses, Set<String> jnicClasses,
                Set<String> interfaces, Map<String, List<String>> subTypes, Map<String, List<String>> superTypes,
                Map<String, Long> solvedKeys, Map<String, Long> classKeyFields, Map<String, Long> classKeyByClass,
                Map<String, ClassDesInfo> desInfos, Map<String, LocalIndyDecoder> indyDecoders,
                Map<MethodKey, ParamState> paramStates) {
            this.cfg = cfg; this.allClasses = allClasses; this.obfClasses = obfClasses; this.jnicClasses = jnicClasses;
            this.interfaces = interfaces; this.subTypes = subTypes; this.superTypes = superTypes;
            this.solvedKeys = solvedKeys; this.classKeyFields = classKeyFields; this.classKeyByClass = classKeyByClass;
            this.desInfos = desInfos; this.indyDecoders = indyDecoders; this.paramStates = paramStates;
        }
    }

    public static SolveResult runAnalysis(String jarPath, Config cfg) throws Exception {
        long t0 = System.currentTimeMillis();
        Map<String, ClassNode> allClasses = new LinkedHashMap<>();
        Set<String> interfaces = new HashSet<>();
        Map<String, List<String>> subTypes = new HashMap<>();
        Map<String, List<String>> superTypes = new HashMap<>();

        // Optionally index bundled libs for accurate interface/superclass resolution (INVOKEINTERFACE vs INVOKEVIRTUAL!)
        if (cfg.libsJar != null && new File(cfg.libsJar).exists()) {
            try (ZipFile lzf = new ZipFile(cfg.libsJar)) {
                Enumeration<? extends ZipEntry> en = lzf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (!ze.getName().endsWith(".class")) continue;
                    ClassReader cr = new ClassReader(lzf.getInputStream(ze).readAllBytes());
                    String nm = cr.getClassName();
                    if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) interfaces.add(nm);
                    if (cr.getSuperName() != null) {
                        subTypes.computeIfAbsent(cr.getSuperName(), k -> new ArrayList<>()).add(nm);
                        superTypes.computeIfAbsent(nm, k -> new ArrayList<>()).add(cr.getSuperName());
                    }
                    for (String itf : cr.getInterfaces()) {
                        subTypes.computeIfAbsent(itf, k -> new ArrayList<>()).add(nm);
                        superTypes.computeIfAbsent(nm, k -> new ArrayList<>()).add(itf);
                    }
                }
            }
        }

        // Load JDK standard interfaces commonly invoked via ZKM indy (java/util/List, Map, Set, Collection, Iterator, Runnable, etc.)
        // We check JDK dynamically via ClassLoader.getSystemResourceAsStream when needed too!
        try (ZipFile zf = new ZipFile(jarPath)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);
                allClasses.put(cn.name, cn);
                if ((cn.access & Opcodes.ACC_INTERFACE) != 0) interfaces.add(cn.name);
                if (cn.superName != null) {
                    subTypes.computeIfAbsent(cn.superName, k -> new ArrayList<>()).add(cn.name);
                    superTypes.computeIfAbsent(cn.name, k -> new ArrayList<>()).add(cn.superName);
                }
                if (cn.interfaces != null) {
                    for (String itf : cn.interfaces) {
                        subTypes.computeIfAbsent(itf, k -> new ArrayList<>()).add(cn.name);
                        superTypes.computeIfAbsent(cn.name, k -> new ArrayList<>()).add(itf);
                    }
                }
            }
        }

        // 1. Solve ZKM LongKeys (if present in this JAR) + extra JNIC call sites + live dump cross-check
        final Map<String, Long> solvedKeys = new HashMap<>();
        if (cfg.zkmNode != null && cfg.zkmTable != null
                && allClasses.containsKey(cfg.zkmNode) && allClasses.containsKey(cfg.zkmTable)) {
            ZkmLongKeyEngine eng = new ZkmLongKeyEngine(allClasses.get(cfg.zkmNode), allClasses.get(cfg.zkmTable));
            List<ZkmLongKeyEngine.CallSite> sites = new ArrayList<>();
            for (ClassNode cn : allClasses.values()) {
                if (cfg.zkmRuntime.contains(cn.name)) continue;
                for (MethodNode m : cn.methods) {
                    long[] ks = ZkmLongKeyEngine.findLongKeyCall(m, cfg.zkmNode);
                    if (ks != null) sites.add(new ZkmLongKeyEngine.CallSite(cn.name + "." + m.name + m.desc, ks[0], ks[1], ks[2]));
                }
            }
            if (cfg.extraLongKeySitesTsv != null && new File(cfg.extraLongKeySitesTsv).exists()) {
                try (BufferedReader br = new BufferedReader(new FileReader(cfg.extraLongKeySitesTsv))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String[] p = line.split("\t");
                        if (p.length == 4) sites.add(new ZkmLongKeyEngine.CallSite(p[0], Long.parseLong(p[1]), Long.parseLong(p[2]), Long.parseLong(p[3])));
                    }
                }
            }
            solvedKeys.putAll(eng.solveAll(sites));
        }

        // Load live dump static final long keys for ground-truth verification & override of any chain edge case
        Map<String, Long> liveKeyByClassField = new HashMap<>();
        if (cfg.liveDumpKeysTsv != null && new File(cfg.liveDumpKeysTsv).exists()) {
            try (BufferedReader br = new BufferedReader(new FileReader(cfg.liveDumpKeysTsv))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String[] p = line.split("\t");
                    if (p.length == 3) liveKeyByClassField.put(p[0] + "." + p[1], Long.parseLong(p[2]));
                }
            }
        }

        // Load optional NativeZkmExtras (native shiftTables, localIndy tables, slotXors, clinit DES, keyFields, BSM kinds)
        String nativeExtrasPath = System.getProperty("nativeExtras");
        NativeZkmExtras nativeExtras = NativeZkmExtras.load(nativeExtrasPath);

        // 2. Collect obfClasses, jnicClasses, classKeyFields, desInfos, local indyDecoders!
        List<ClassNode> obfClasses = new ArrayList<>();
        Set<String> jnicClasses = new HashSet<>();
        Map<String, Long> classKeyFields = new HashMap<>();
        Map<String, Long> classKeyByClass = new HashMap<>();
        Map<String, ClassDesInfo> desInfos = new HashMap<>();
        Map<String, LocalIndyDecoder> indyDecoders = new HashMap<>();
        int liveOverrides = 0;

        for (ClassNode cn : allClasses.values()) {
            if (!cfg.isTarget(cn.name)) continue;
            boolean isJnic = cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader") || (m.access & Opcodes.ACC_NATIVE) != 0);
            if (isJnic) jnicClasses.add(cn.name);
            obfClasses.add(cn);

            // Parse LocalIndyDecoder if present (works on both pure-Java and hybrid/native JNIC classes!)
            LocalIndyDecoder localIndy = LocalIndyDecoder.tryParse(cn, nativeExtras);
            if (localIndy != null) indyDecoders.put(cn.name, localIndy);

            ClassDesInfo info = new ClassDesInfo();
            // Classify all CallSite BSMs in `cn` (both Java and native!)
            classifyBsms(cn, info);
            Map<String, String> natBsms = nativeExtras.bsmKinds.get(cn.name);
            if (natBsms != null) {
                for (Map.Entry<String, String> be : natBsms.entrySet()) {
                    info.bsmKinds.put(be.getKey(), BsmKind.valueOf(be.getValue()));
                }
            }

            // Prefer pure-Java `$jnicClinit()V` if present (hybrid JNIC classes)
            MethodNode cl = cn.methods.stream()
                    .filter(m -> m.name.equals("$jnicClinit") && m.desc.equals("()V") && m.instructions.size() > 0)
                    .findFirst().orElse(null);
            if (cl == null) {
                cl = cn.methods.stream().filter(m -> m.name.equals("<clinit>") && m.instructions.size() > 0).findFirst().orElse(null);
            }
            Long cKey = (cl != null) ? solvedKeys.get(cn.name + "." + cl.name + "()V") : null;
            if (cKey == null) cKey = solvedKeys.get(cn.name + ".<clinit>()V");
            if (cKey == null) cKey = solvedKeys.get(cn.name + ".$jnicClinit()V");
            if (cKey != null) {
                String keyField = (cl != null) ? findPutStaticLongAfterKeyCall(cl, cn.name, cfg.zkmIface) : null;
                if (keyField == null) keyField = nativeExtras.keyFields.get(cn.name);
                if (keyField == null) {
                    // Check liveKeyByClassField override or fallback to static final long field named a/b/c
                    for (Map.Entry<String, Long> le : liveKeyByClassField.entrySet()) {
                        if (le.getKey().startsWith(cn.name + ".")) {
                            keyField = le.getKey().substring(cn.name.length() + 1);
                            break;
                        }
                    }
                    if (keyField == null) {
                        for (FieldNode fn : cn.fields) {
                            if ((fn.access & Opcodes.ACC_STATIC) != 0 && (fn.access & Opcodes.ACC_FINAL) != 0
                                    && fn.desc.equals("J") && (fn.name.equals("a") || fn.name.equals("b") || fn.name.equals("c"))) {
                                keyField = fn.name;
                                break;
                            }
                        }
                    }
                }
                if (keyField != null) {
                    Long liveVal = liveKeyByClassField.get(cn.name + "." + keyField);
                    if (liveVal != null && liveVal.longValue() != cKey.longValue()) {
                        cKey = liveVal;
                        solvedKeys.put(cn.name + ".<clinit>()V", cKey);
                        liveOverrides++;
                    }
                    classKeyFields.put(cn.name + "." + keyField, cKey);
                    classKeyByClass.put(cn.name, cKey);
                    info.keyFieldName = keyField;
                    info.classKey = cKey;
                }
            }
            if (cl != null && cKey != null) {
                long clinitXor = findClinitXorSafe(cl, cfg.zkmIface);
                long desKey = cKey ^ clinitXor;

                // Extract DES/CBC/PKCS5Padding strings (either for (IJ)String array or direct <clinit> strings)
                if (containsLdc(cl, "DES/CBC/PKCS5Padding")) {
                    try {
                        List<String> strs = extractAllClinitDesStrings(cl, desKey);
                        MethodNode aij = cn.methods.stream()
                                .filter(m -> m.desc.equals("(IJ)Ljava/lang/String;")
                                        && (m.access & Opcodes.ACC_STATIC) != 0
                                        && containsLdc(m, "DES/CBC/PKCS5Padding"))
                                .findFirst().orElse(null);
                        if (aij != null) {
                            info.hasAij = true;
                            info.strHelperKey = aij.name + aij.desc;
                            info.encryptedArray = strs.toArray(new String[0]);
                            info.slotXor = findSlotXor(aij);
                        } else {
                            info.hasAij = false;
                            info.clinitDirectStrings = strs;
                        }
                    } catch (Exception ex) {
                        System.err.println("WARN: DES string extract failed for " + cn.name + ": " + ex);
                    }
                }

                // Extract DES/CBC/NoPadding long[] tables for (IJ)I and (IJ)J!
                if (containsLdc(cl, "DES/CBC/NoPadding")) {
                    try {
                        Map<String, long[]> tables = extractClinitNoPaddingLongTables(cl, cn.name, desKey);
                        info.numArrayFields.addAll(tables.keySet());
                        for (MethodNode m : cn.methods) {
                            if ((m.access & Opcodes.ACC_STATIC) == 0 || m.instructions.size() == 0) continue;
                            if ((m.desc.equals("(IJ)I") || m.desc.equals("(IJ)J")) && containsLdc(m, "DES/CBC/NoPadding")) {
                                String arrF = findGetStaticLongArrayField(m, cn.name);
                                if (arrF != null && tables.containsKey(arrF)) {
                                    int sx = findSlotXor(m);
                                    NumTableInfo nti = new NumTableInfo(arrF, tables.get(arrF), sx, m.desc.equals("(IJ)J"), m.name + m.desc);
                                    if (nti.isLong) info.longTable = nti;
                                    else info.intTable = nti;
                                }
                            }
                        }
                    } catch (Exception ex) {
                        System.err.println("WARN: DES NoPadding extract failed for " + cn.name + ": " + ex);
                    }
                }
            }
            // Supplement with NativeZkmExtras DES tables (for classes whose <clinit> and (IJ)* helpers are native!)
            if (cKey != null && nativeExtras.clinitDes.containsKey(cn.name)) {
                NativeZkmExtras.ClinitDesData cd = nativeExtras.clinitDes.get(cn.name);
                Map<String, NativeZkmExtras.SlotXorData> sxs = nativeExtras.slotXors.getOrDefault(cn.name, Map.of());
                if (cd.hasXor) {
                    long desKey = cKey ^ cd.clinitXor;
                    if (!info.hasAij && !cd.pkcsBlobs.isEmpty() && sxs.containsKey("str")) {
                        try {
                            List<String> strs = decryptNativePkcsBlobs(cd.pkcsBlobs, desKey);
                            if (!strs.isEmpty()) {
                                NativeZkmExtras.SlotXorData sxStr = sxs.get("str");
                                info.hasAij = true;
                                info.strHelperKey = sxStr.methodKey;
                                info.encryptedArray = strs.toArray(new String[0]);
                                info.slotXor = sxStr.slotXor;
                            }
                        } catch (Exception ex) {
                            System.err.println("WARN: Native DES string extract failed for " + cn.name + ": " + ex);
                        }
                    }
                    if (!cd.noPadBlocks.isEmpty()) {
                        Map<String, long[]> tables = new LinkedHashMap<>();
                        for (NativeZkmExtras.NoPadBlock blk : cd.noPadBlocks) {
                            if (blk.field == null) continue;
                            try {
                                List<Long> vals = new ArrayList<>();
                                for (String s : blk.blobs) {
                                    byte[] raw = s.getBytes(StandardCharsets.ISO_8859_1);
                                    for (int p = 0; p + 8 <= raw.length; p += 8) {
                                        long enc = ((long) (raw[p] & 0xFF) << 56) | ((long) (raw[p + 1] & 0xFF) << 48)
                                                | ((long) (raw[p + 2] & 0xFF) << 40) | ((long) (raw[p + 3] & 0xFF) << 32)
                                                | ((long) (raw[p + 4] & 0xFF) << 24) | ((long) (raw[p + 5] & 0xFF) << 16)
                                                | ((long) (raw[p + 6] & 0xFF) << 8) | ((long) (raw[p + 7] & 0xFF));
                                        vals.add(ZkmDesHelper.decryptLongNoPadding(enc, desKey));
                                    }
                                }
                                if (!vals.isEmpty()) {
                                    long[] arr = new long[vals.size()];
                                    for (int k = 0; k < vals.size(); k++) arr[k] = vals.get(k);
                                    tables.put(blk.field, arr);
                                }
                            } catch (Exception ex) {
                                System.err.println("WARN: Native DES NoPadding failed for " + cn.name + "." + blk.field + ": " + ex);
                            }
                        }
                        info.numArrayFields.addAll(tables.keySet());
                        NativeZkmExtras.SlotXorData sxInt = sxs.get("int");
                        if (info.intTable == null && sxInt != null && sxInt.arrayField != null && tables.containsKey(sxInt.arrayField)) {
                            info.intTable = new NumTableInfo(sxInt.arrayField, tables.get(sxInt.arrayField), sxInt.slotXor, false, sxInt.methodKey);
                        }
                        NativeZkmExtras.SlotXorData sxLong = sxs.get("long");
                        if (info.longTable == null && sxLong != null && sxLong.arrayField != null && tables.containsKey(sxLong.arrayField)) {
                            info.longTable = new NumTableInfo(sxLong.arrayField, tables.get(sxLong.arrayField), sxLong.slotXor, true, sxLong.methodKey);
                        }
                    }
                }
            }
            if (info.keyFieldName != null || info.hasAij || info.clinitDirectStrings != null
                    || info.intTable != null || info.longTable != null || !info.bsmKinds.isEmpty()) {
                desInfos.put(cn.name, info);
            }
        }

        // Also index JDK interfaces referenced by ANY resolved member (so java/util/List, Map, etc. get INVOKEINTERFACE!)
        addJdkInterfaces(interfaces);

        System.out.printf("Loaded obf=%d, jnic=%d, localIndys=%d, desInfos=%d, liveOverrides=%d (%dms)%n",
                obfClasses.size(), jnicClasses.size(), indyDecoders.size(), desInfos.size(), liveOverrides,
                System.currentTimeMillis() - t0);

        // 3. Build method map & hierarchy families
        Map<MethodKey, MethodNode> methodMap = new LinkedHashMap<>();
        for (ClassNode cn : obfClasses) {
            for (MethodNode mn : cn.methods) {
                methodMap.put(new MethodKey(cn.name, mn.name, mn.desc), mn);
            }
        }
        Map<MethodKey, Set<MethodKey>> hierarchyTargets = buildHierarchyFamilies(methodMap, subTypes, superTypes);
        Map<MethodKey, ParamState> paramStates = new HashMap<>();
        for (MethodKey mk : methodMap.keySet()) paramStates.put(mk, new ParamState());

        // 4. Phase 1: Forward propagation
        runForwardPropagation(methodMap, hierarchyTargets, subTypes, superTypes, classKeyFields, solvedKeys,
                desInfos, indyDecoders, interfaces, paramStates, cfg.zkmIface, methodMap.keySet());
        System.out.println("After Forward Prop (" + (System.currentTimeMillis() - t0) + "ms):");
        printStats(obfClasses, desInfos, classKeyFields, solvedKeys, indyDecoders, interfaces, paramStates, cfg.zkmIface);

        // 5. Phase 2: Iterative Parallel Backward Key Solving (callee inversion + LocalIndy structural inversion) + Forward Re-prop!
        int curMaxProd = 80_000;
        boolean didHighCap = false;
        for (int round = 1; round <= 10; round++) {
            final int maxProd = curMaxProd;
            record BackHit(MethodKey mk, MethodNode mn, KeyPrologue kp, long rawCombined) {}
            List<BackHit> hits = obfClasses.parallelStream().flatMap(cn -> {
                ClassDesInfo des = desInfos.get(cn.name);
                LocalIndyDecoder localIndy = indyDecoders.get(cn.name);
                List<BackHit> localHits = new ArrayList<>();
                for (MethodNode mn : cn.methods) {
                    if (mn.instructions.size() == 0) continue;
                    MethodKey mk = new MethodKey(cn.name, mn.name, mn.desc);
                    if (!hasUnresolvedIndyOrNeedsKey(cn, mn, des, localIndy, classKeyFields, solvedKeys, paramStates.get(mk), cfg.zkmIface)) {
                        continue;
                    }
                    KeyPrologue kp = detectKeyPrologue(cn.name, mn, classKeyFields);
                    if (kp == null) continue;

                    Long recoveredCtx = solveCtxSymbolically(
                            cn, mn, kp, classKeyFields, classKeyByClass.get(cn.name),
                            des, localIndy, methodMap, hierarchyTargets, subTypes, superTypes,
                            paramStates, interfaces, allClasses, cfg.zkmIface, maxProd);

                    if (recoveredCtx != null) {
                        long rawCombined = (kp.xorsClassKey && classKeyByClass.containsKey(cn.name))
                                ? (recoveredCtx ^ classKeyByClass.get(cn.name)) : recoveredCtx;
                        localHits.add(new BackHit(mk, mn, kp, rawCombined));
                    }
                }
                return localHits.stream();
            }).toList();

            Set<MethodKey> newlySolved = new LinkedHashSet<>();
            int backHits = 0;
            for (BackHit h : hits) {
                boolean changed = injectRawCombinedIntoParams(h.mk, h.mn, h.kp, h.rawCombined, paramStates, hierarchyTargets);
                if (changed) {
                    newlySolved.add(h.mk);
                    Set<MethodKey> fam = hierarchyTargets.get(h.mk);
                    if (fam != null) newlySolved.addAll(fam);
                    backHits++;
                }
            }
            System.out.println("Back-solve round " + round + " (cap=" + maxProd + "): newly solved " + backHits + " methods (" + (System.currentTimeMillis() - t0) + "ms)");
            if (newlySolved.isEmpty()) {
                if (!didHighCap) {
                    didHighCap = true;
                    curMaxProd = 2_000_000;
                    continue;
                }
                break;
            }
            runForwardPropagation(methodMap, hierarchyTargets, subTypes, superTypes, classKeyFields, solvedKeys,
                    desInfos, indyDecoders, interfaces, paramStates, cfg.zkmIface, newlySolved);
        }

        // 5b. Seed optional extra parameter keys (from ported JNIC callers) ONLY for still-unresolved slots (zero regression!)
        String extraParamKeysPath = System.getProperty("extraParamKeys");
        if (extraParamKeysPath != null && new File(extraParamKeysPath).exists()) {
            Map<MethodKey, Map<Integer, Long>> extraByMethod = new LinkedHashMap<>();
            try (BufferedReader br = new BufferedReader(new FileReader(extraParamKeysPath))) {
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] p = line.split("\t");
                    if (p.length >= 5) {
                        extraByMethod.computeIfAbsent(new MethodKey(p[0], p[1], p[2]), k -> new LinkedHashMap<>())
                                .put(Integer.parseInt(p[3]), Long.parseLong(p[4]));
                    }
                }
            }
            Set<MethodKey> seededMethods = new LinkedHashSet<>();
            int accepted = 0, rejected = 0;
            for (Map.Entry<MethodKey, Map<Integer, Long>> e : extraByMethod.entrySet()) {
                MethodKey mk = e.getKey();
                MethodNode mn = methodMap.get(mk);
                ParamState ps = paramStates.get(mk);
                if (mn == null || ps == null) continue;
                // Only seed into methods that still have unresolved indys or missing key prologue params
                ClassNode cn = allClasses.get(mk.owner);
                ClassDesInfo des = desInfos.get(mk.owner);
                LocalIndyDecoder localIndy = indyDecoders.get(mk.owner);
                if (!hasUnresolvedIndyOrNeedsKey(cn, mn, des, localIndy, classKeyFields, solvedKeys, ps, cfg.zkmIface)) continue;
                // Validate candidate params do not cause ANY decrypt failure!
                ParamState trial = new ParamState();
                trial.consts.putAll(ps.consts);
                trial.tops.addAll(ps.tops);
                boolean addedAny = false;
                for (Map.Entry<Integer, Long> sv : e.getValue().entrySet()) {
                    if (!trial.consts.containsKey(sv.getKey()) && !trial.tops.contains(sv.getKey())) {
                        trial.consts.put(sv.getKey(), sv.getValue());
                        addedAny = true;
                    }
                }
                if (!addedAny) continue;
                if (des != null && !trialHasZeroFailures(cn, mn, des, localIndy, classKeyFields, solvedKeys, trial, interfaces, cfg.zkmIface)) {
                    rejected++;
                    continue;
                }
                ps.consts.putAll(trial.consts);
                seededMethods.add(mk);
                Set<MethodKey> fam = hierarchyTargets.get(mk);
                if (fam != null) {
                    for (MethodKey fm : fam) {
                        ParamState fps = paramStates.get(fm);
                        if (fps != null) {
                            for (Map.Entry<Integer, Long> sv : e.getValue().entrySet()) {
                                if (!fps.consts.containsKey(sv.getKey()) && !fps.tops.contains(sv.getKey())) {
                                    fps.consts.put(sv.getKey(), sv.getValue());
                                    seededMethods.add(fm);
                                }
                            }
                        }
                    }
                }
                accepted++;
            }
            System.out.println("Seeded " + accepted + " extra JNIC-caller methods (rejected=" + rejected + ") from " + extraParamKeysPath);
            if (!seededMethods.isEmpty()) {
                runForwardPropagation(methodMap, hierarchyTargets, subTypes, superTypes, classKeyFields, solvedKeys,
                        desInfos, indyDecoders, interfaces, paramStates, cfg.zkmIface, seededMethods);
            }
        }

        System.out.println("FINAL after Back-Solve (" + (System.currentTimeMillis() - t0) + "ms):");
        printStats(obfClasses, desInfos, classKeyFields, solvedKeys, indyDecoders, interfaces, paramStates, cfg.zkmIface);

        return new SolveResult(cfg, allClasses, obfClasses, jnicClasses, interfaces, subTypes, superTypes,
                solvedKeys, classKeyFields, classKeyByClass, desInfos, indyDecoders, paramStates);
    }

    // ---- BSM & DES Parsers ----

    static void classifyBsms(ClassNode cn, ClassDesInfo info) {
        for (MethodNode m : cn.methods) {
            if ((m.access & Opcodes.ACC_STATIC) == 0 || m.instructions.size() == 0) continue;
            if (!m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;")) {
                continue;
            }
            // Look at the MethodHandle LDC (Java 8+ ZKM) OR MethodType descriptor String inside the BSM!
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof LdcInsnNode ldc) {
                    String s = null;
                    if (ldc.cst instanceof Handle h) s = h.getDesc();
                    else if (ldc.cst instanceof String str) s = str;
                    if (s == null) continue;
                    if (s.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;")
                            || s.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;")) {
                        info.bsmKinds.put(m.name + m.desc, BsmKind.STRING);
                        break;
                    } else if (s.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)I")) {
                        info.bsmKinds.put(m.name + m.desc, BsmKind.INT);
                        break;
                    } else if (s.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)J")) {
                        info.bsmKinds.put(m.name + m.desc, BsmKind.LONG);
                        break;
                    } else if (s.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)Ljava/lang/Object;")) {
                        info.bsmKinds.put(m.name + m.desc, BsmKind.MEMBER);
                        break;
                    }
                }
            }
        }
    }

    static long findClinitXorSafe(MethodNode clinit, String zkmIface) {
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(clinit.instructions);
        boolean sawA = false;
        for (int i = 0; i < insns.size() - 1; i++) {
            if (insns.get(i) instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                sawA = true;
            } else if (sawA && insns.get(i) instanceof LdcInsnNode l && l.cst instanceof Long lv
                    && insns.get(i + 1).getOpcode() == Opcodes.LXOR) {
                return lv;
            }
        }
        return 0L;
    }

    /** Decrypt ZKM DES/CBC/PKCS5Padding native clinit string blobs (handles both chunked and single blobs). */
    static List<String> decryptNativePkcsBlobs(List<String> blobs, long desKey) throws Exception {
        List<String> results = new ArrayList<>();
        for (String s : blobs) {
            List<String> parsed = trySplitAndDecryptPkcs(s, desKey);
            if (parsed != null) results.addAll(parsed);
        }
        return results;
    }

    private static List<String> trySplitAndDecryptPkcs(String s, long desKey) {
        int totalLen = s.length();
        // Try chunked parse for every valid firstLen (smallest first, verify ALL chunks decrypt cleanly!)
        for (int firstLen = 8; firstLen <= Math.min(totalLen, 256); firstLen += 8) {
            int pos = 0, clen = firstLen;
            List<String> chunks = new ArrayList<>();
            boolean ok = true;
            while (true) {
                if (pos + clen > totalLen) { ok = false; break; }
                chunks.add(s.substring(pos, pos + clen));
                pos += clen;
                if (pos == totalLen) break;
                clen = s.charAt(pos);
                if (clen == 0 || (clen & 7) != 0) { ok = false; break; }
                pos++;
            }
            if (!ok) continue;
            List<String> dec = new ArrayList<>(chunks.size());
            boolean allOk = true;
            for (String ch : chunks) {
                try {
                    dec.add(ZkmDesHelper.decryptString(ch, desKey));
                } catch (Exception ex) {
                    allOk = false;
                    break;
                }
            }
            if (allOk) return dec;
        }
        // Fallback: single whole-blob decrypt if length is multiple of 8
        if ((totalLen & 7) == 0 && totalLen > 0) {
            try {
                return List.of(ZkmDesHelper.decryptString(s, desKey));
            } catch (Exception ignored) {}
        }
        return null;
    }

    static List<String> extractAllClinitDesStrings(MethodNode clinit, long desKey) throws Exception {
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(clinit.instructions);
        // Stop scanning before any "DES/CBC/NoPadding" block!
        int limit = insns.size();
        int pkcsStart = -1;
        for (int i = 0; i < insns.size(); i++) {
            if (insns.get(i) instanceof LdcInsnNode l) {
                if ("DES/CBC/PKCS5Padding".equals(l.cst) && pkcsStart < 0) pkcsStart = i;
                else if ("DES/CBC/NoPadding".equals(l.cst) && pkcsStart >= 0) { limit = i; break; }
            }
        }
        if (pkcsStart < 0) return List.of();
        List<String> results = new ArrayList<>();
        for (int i = pkcsStart; i < limit; i++) {
            if (!(insns.get(i) instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String s)) continue;
            if (s.equals("DES/CBC/PKCS5Padding") || s.equals("DES") || s.equals("ISO-8859-1")) continue;
            if (i + 3 < limit
                    && insns.get(i + 1).getOpcode() == Opcodes.DUP
                    && insns.get(i + 2).getOpcode() == Opcodes.ASTORE
                    && insns.get(i + 3) instanceof MethodInsnNode mi && mi.name.equals("length")) {
                int firstLen = -1, initPos = -1, found = 0;
                for (int j = i + 4; j < Math.min(i + 12, limit) && found < 2; j++) {
                    Integer iv = ZkmLongKeyEngine.getIntConst(insns.get(j));
                    if (iv != null) { if (found == 0) firstLen = iv; else initPos = iv; found++; }
                }
                int pos = initPos;
                int chunkLen = firstLen;
                int totalLen = s.length();
                while (true) {
                    pos++;
                    results.add(ZkmDesHelper.decryptString(s.substring(pos, pos + chunkLen), desKey));
                    pos += chunkLen;
                    if (pos >= totalLen) break;
                    chunkLen = s.charAt(pos);
                }
            } else if (i + 2 < limit
                    && ZkmLongKeyEngine.getIntConst(insns.get(i + 1)) != null
                    && insns.get(i + 2).getOpcode() == Opcodes.GOTO) {
                results.add(ZkmDesHelper.decryptString(s, desKey));
            } else if (i + 2 < limit
                    && insns.get(i + 1) instanceof LdcInsnNode l2 && "ISO-8859-1".equals(l2.cst)
                    && insns.get(i + 2) instanceof MethodInsnNode m2 && m2.name.equals("getBytes")) {
                // Direct single-string inline DES without GOTO
                results.add(ZkmDesHelper.decryptString(s, desKey));
            }
        }
        return results;
    }

    /** Extract all `DES/CBC/NoPadding` encrypted `long[]` tables from `<clinit>`. */
    static Map<String, long[]> extractClinitNoPaddingLongTables(MethodNode clinit, String owner, long desKey) throws Exception {
        Map<String, long[]> out = new LinkedHashMap<>();
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(clinit.instructions);
        for (int i = 0; i < insns.size(); i++) {
            if (!(insns.get(i) instanceof LdcInsnNode l && "DES/CBC/NoPadding".equals(l.cst))) continue;
            // Find the end of this NoPadding block (next "DES/CBC/NoPadding" or PUTSTATIC owner.?:[J)
            List<Long> vals = new ArrayList<>();
            String putField = null;
            for (int j = i + 1; j < insns.size(); j++) {
                AbstractInsnNode cur = insns.get(j);
                if (cur instanceof LdcInsnNode l2 && "DES/CBC/NoPadding".equals(l2.cst)) break;
                if (cur instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(owner) && fi.desc.equals("[J")) {
                    putField = fi.name;
                    break;
                }
                if (cur instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                    if (s.equals("DES") || s.equals("ISO-8859-1") || s.equals("DES/CBC/PKCS5Padding")) continue;
                    // Look ahead: either `DUP; ASTORE; INVOKEVIRTUAL String.length()` (8-byte chunked loop)
                    // OR `LDC "ISO-8859-1"; INVOKEVIRTUAL getBytes` (single 8-byte string)
                    boolean isChunked = (j + 3 < insns.size()
                            && insns.get(j + 1).getOpcode() == Opcodes.DUP
                            && insns.get(j + 2).getOpcode() == Opcodes.ASTORE
                            && insns.get(j + 3) instanceof MethodInsnNode mi && mi.name.equals("length"));
                    boolean isSingle = (j + 2 < insns.size()
                            && ZkmLongKeyEngine.getIntConst(insns.get(j + 1)) != null
                            && insns.get(j + 2).getOpcode() == Opcodes.GOTO);
                    if (isChunked || isSingle) {
                        byte[] raw = s.getBytes(StandardCharsets.ISO_8859_1);
                        for (int p = 0; p + 8 <= raw.length; p += 8) {
                            long enc = ((long) (raw[p] & 0xFF) << 56) | ((long) (raw[p + 1] & 0xFF) << 48)
                                    | ((long) (raw[p + 2] & 0xFF) << 40) | ((long) (raw[p + 3] & 0xFF) << 32)
                                    | ((long) (raw[p + 4] & 0xFF) << 24) | ((long) (raw[p + 5] & 0xFF) << 16)
                                    | ((long) (raw[p + 6] & 0xFF) << 8) | ((long) (raw[p + 7] & 0xFF));
                            vals.add(ZkmDesHelper.decryptLongNoPadding(enc, desKey));
                        }
                    }
                }
            }
            if (putField != null && !vals.isEmpty()) {
                long[] arr = new long[vals.size()];
                for (int k = 0; k < vals.size(); k++) arr[k] = vals.get(k);
                out.put(putField, arr);
            }
        }
        return out;
    }

    static String findGetStaticLongArrayField(MethodNode mn, String owner) {
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                    && fi.owner.equals(owner) && fi.desc.equals("[J")) {
                return fi.name;
            }
        }
        return null;
    }

    static int findSlotXor(MethodNode mn) {
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(mn.instructions);
        for (int i = 0; i < insns.size() - 2; i++) {
            if (insns.get(i).getOpcode() == Opcodes.IXOR) {
                Integer iv = ZkmLongKeyEngine.getIntConst(insns.get(i + 1));
                if (iv != null && insns.get(i + 2).getOpcode() == Opcodes.IXOR) return iv;
            }
        }
        throw new IllegalStateException("No slotXor found in " + mn.name + mn.desc);
    }

    static String findPutStaticLongAfterKeyCall(MethodNode clinit, String owner, String zkmIface) {
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(clinit.instructions);
        for (int i = 0; i < insns.size() - 1; i++) {
            if (insns.get(i) instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                if (insns.get(i + 1) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(owner) && fi.desc.equals("J")) {
                    return fi.name;
                }
            }
        }
        return null;
    }

    static boolean containsLdc(MethodNode m, String target) {
        for (AbstractInsnNode ins : m.instructions) {
            if (ins instanceof LdcInsnNode l && target.equals(l.cst)) return true;
        }
        return false;
    }

    static void addJdkInterfaces(Set<String> interfaces) {
        String[] common = {
            "java/lang/Runnable", "java/lang/Comparable", "java/lang/CharSequence", "java/lang/Iterable",
            "java/lang/AutoCloseable", "java/lang/Cloneable", "java/io/Closeable", "java/io/Flushable",
            "java/io/Serializable", "java/io/DataInput", "java/io/DataOutput", "java/io/FilenameFilter", "java/io/FileFilter",
            "java/util/Collection", "java/util/List", "java/util/Set", "java/util/SortedSet", "java/util/NavigableSet",
            "java/util/Queue", "java/util/Deque", "java/util/Map", "java/util/Map$Entry", "java/util/SortedMap",
            "java/util/NavigableMap", "java/util/Iterator", "java/util/ListIterator", "java/util/Enumeration",
            "java/util/Comparator", "java/util/RandomAccess", "java/util/Spliterator",
            "java/util/concurrent/ConcurrentMap", "java/util/concurrent/BlockingQueue", "java/util/concurrent/Callable",
            "java/util/concurrent/Executor", "java/util/concurrent/ExecutorService", "java/util/concurrent/ScheduledExecutorService",
            "java/util/concurrent/Future", "java/util/concurrent/ScheduledFuture", "java/util/concurrent/locks/Lock",
            "java/util/function/Function", "java/util/function/BiFunction", "java/util/function/Consumer",
            "java/util/function/BiConsumer", "java/util/function/Predicate", "java/util/function/BiPredicate",
            "java/util/function/Supplier", "java/util/function/UnaryOperator", "java/util/function/BinaryOperator",
            "java/util/function/ToIntFunction", "java/util/function/ToDoubleFunction", "java/util/function/ToLongFunction",
            "java/util/stream/Stream", "java/util/stream/IntStream", "java/util/stream/DoubleStream",
            "java/util/stream/LongStream", "java/util/stream/BaseStream", "java/util/stream/Collector",
            "java/nio/file/Path", "java/nio/file/DirectoryStream", "java/nio/channels/Channel",
            "java/nio/channels/ByteChannel", "java/nio/channels/ReadableByteChannel", "java/nio/channels/WritableByteChannel",
            "java/security/Key", "java/security/PublicKey", "java/security/PrivateKey", "java/security/Principal",
            "javax/crypto/SecretKey", "java/awt/Shape", "java/awt/Stroke", "java/awt/Paint", "java/awt/Composite",
            "java/awt/datatransfer/Transferable", "java/awt/event/ActionListener", "java/awt/image/RenderedImage",
            "java/lang/reflect/AnnotatedElement", "java/lang/reflect/Type", "java/lang/reflect/ParameterizedType",
            "java/lang/Appendable", "java/lang/Readable"
        };
        Collections.addAll(interfaces, common);
    }

    public static boolean isInterfaceDynamic(String internalName, Set<String> interfaces) {
        if (interfaces.contains(internalName)) return true;
        if (internalName.startsWith("java/") || internalName.startsWith("javax/") || internalName.startsWith("sun/")
                || internalName.startsWith("org/w3c/") || internalName.startsWith("org/xml/") || internalName.startsWith("javafx/")) {
            try (InputStream is = ClassLoader.getSystemResourceAsStream(internalName + ".class")) {
                if (is != null) {
                    ClassReader cr = new ClassReader(is.readAllBytes());
                    if ((cr.getAccess() & Opcodes.ACC_INTERFACE) != 0) {
                        interfaces.add(internalName);
                        return true;
                    }
                }
            } catch (Exception ignored) {}
        }
        return false;
    }

    // ---- Two-pass pruned analyzer ----

    public static Frame<ConstVal>[] analyzePruned(String owner, MethodNode mn, ConstInterpreter interp) throws AnalyzerException {
        Frame<ConstVal>[] pass1 = new Analyzer<>(interp).analyze(owner, mn);
        AbstractInsnNode[] insns = mn.instructions.toArray();
        KeyPrologue kp = null;
        boolean kpChecked = false;
        Map<Integer, Boolean> jumpTaken = null;
        for (int i = 0; i < insns.length; i++) {
            Frame<ConstVal> f = pass1[i];
            if (f == null || !(insns[i] instanceof JumpInsnNode ji)) continue;
            int op = ji.getOpcode();
            if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) {
                int prev = i - 1;
                while (prev >= 0 && insns[prev].getOpcode() < 0) prev--;
                if (prev < 0) continue;
                int prevOp = insns[prev].getOpcode();
                boolean allowed = (prevOp == Opcodes.LCMP);
                if (!allowed && prevOp == Opcodes.ILOAD) {
                    if (!kpChecked) { kp = detectKeyPrologue(owner, mn, interp.classKeyFields); kpChecked = true; }
                    if (kp != null && kp.paramSlots.contains(((VarInsnNode) insns[prev]).var)) allowed = true;
                }
                if (!allowed) continue;
                ConstVal v = f.getStack(f.getStackSize() - 1);
                if (v.isConst()) {
                    int iv = (int) v.val;
                    boolean taken = switch (op) {
                        case Opcodes.IFEQ -> iv == 0; case Opcodes.IFNE -> iv != 0;
                        case Opcodes.IFLT -> iv < 0; case Opcodes.IFGE -> iv >= 0;
                        case Opcodes.IFGT -> iv > 0; case Opcodes.IFLE -> iv <= 0;
                        default -> false;
                    };
                    if (jumpTaken == null) jumpTaken = new LinkedHashMap<>();
                    jumpTaken.put(i, taken);
                }
            }
        }
        if (jumpTaken == null) return pass1;
        List<AbstractInsnNode> origJumps = new ArrayList<>(), replacements = new ArrayList<>(), extraPops = new ArrayList<>();
        for (Map.Entry<Integer, Boolean> e : jumpTaken.entrySet()) {
            JumpInsnNode ji = (JumpInsnNode) insns[e.getKey()];
            InsnNode pop = new InsnNode(Opcodes.POP);
            AbstractInsnNode repl = e.getValue() ? new JumpInsnNode(Opcodes.GOTO, ji.label) : new InsnNode(Opcodes.NOP);
            mn.instructions.insertBefore(ji, pop);
            mn.instructions.set(ji, repl);
            origJumps.add(ji); replacements.add(repl); extraPops.add(pop);
        }
        try {
            Frame<ConstVal>[] p2 = new Analyzer<>(interp).analyze(owner, mn);
            Frame<ConstVal>[] mapped = new Frame[insns.length];
            int p2Idx = 0;
            for (int origIdx = 0; origIdx < insns.length; origIdx++) {
                mapped[origIdx] = p2[p2Idx];
                p2Idx += jumpTaken.containsKey(origIdx) ? 2 : 1;
            }
            return mapped;
        } finally {
            for (int k = 0; k < origJumps.size(); k++) {
                mn.instructions.remove(extraPops.get(k));
                mn.instructions.set(replacements.get(k), origJumps.get(k));
            }
        }
    }

    // ---- Key Prologue Detection ----

    static void recordSplitVar(int var, int shL, int shR, Type t,
            List<Integer> slots, List<Integer> widths, List<Integer> offsets) {
        int width, offset;
        if (shL > 0 && shR > 0) { width = 64 - shL; offset = shL - shR; }
        else if (shL > 0) { width = 64 - shL; offset = shL; }
        else { width = (t == Type.BYTE_TYPE) ? 8 : (t == Type.SHORT_TYPE || t == Type.CHAR_TYPE) ? 16 : (t == Type.INT_TYPE ? 32 : 64); offset = 0; }
        slots.add(var); widths.add(width); offsets.add(offset);
    }

    public static KeyPrologue detectKeyPrologue(String owner, MethodNode mn, Map<String, Long> classKeyFields) {
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        List<AbstractInsnNode> insns = ZkmLongKeyEngine.realInsns(mn.instructions);

        // Object[] packed-parameter prologue: ([Ljava/lang/Object;)*
        if (argTypes.length == 1 && argTypes[0].getDescriptor().equals("[Ljava/lang/Object;")) {
            int scanLim = Math.min(insns.size(), 90);
            Map<Integer, Integer> localToArrIdx = new LinkedHashMap<>();
            Map<Integer, Type> localToType = new LinkedHashMap<>();
            int unpackEnd = 0;
            for (int i = 0; i < scanLim - 4; i++) {
                Integer idx = ZkmLongKeyEngine.getIntConst(insns.get(i));
                if (idx != null && insns.get(i + 1).getOpcode() == Opcodes.AALOAD
                        && insns.get(i + 2) instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.CHECKCAST
                        && insns.get(i + 3) instanceof MethodInsnNode mi
                        && insns.get(i + 4) instanceof VarInsnNode sv) {
                    int sop = sv.getOpcode();
                    if (ti.desc.equals("java/lang/Long") && mi.name.equals("longValue") && sop == Opcodes.LSTORE) {
                        localToArrIdx.put(sv.var, idx);
                        localToType.put(sv.var, Type.LONG_TYPE);
                        unpackEnd = Math.max(unpackEnd, i + 5);
                    } else if (ti.desc.equals("java/lang/Integer") && mi.name.equals("intValue") && sop == Opcodes.ISTORE) {
                        localToArrIdx.put(sv.var, idx);
                        localToType.put(sv.var, Type.INT_TYPE);
                        unpackEnd = Math.max(unpackEnd, i + 5);
                    } else if (ti.desc.equals("java/lang/Short") && mi.name.equals("shortValue") && sop == Opcodes.ISTORE) {
                        localToArrIdx.put(sv.var, idx);
                        localToType.put(sv.var, Type.SHORT_TYPE);
                        unpackEnd = Math.max(unpackEnd, i + 5);
                    } else if (ti.desc.equals("java/lang/Character") && mi.name.equals("charValue") && sop == Opcodes.ISTORE) {
                        localToArrIdx.put(sv.var, idx);
                        localToType.put(sv.var, Type.CHAR_TYPE);
                        unpackEnd = Math.max(unpackEnd, i + 5);
                    } else if (ti.desc.equals("java/lang/Byte") && mi.name.equals("byteValue") && sop == Opcodes.ISTORE) {
                        localToArrIdx.put(sv.var, idx);
                        localToType.put(sv.var, Type.BYTE_TYPE);
                        unpackEnd = Math.max(unpackEnd, i + 5);
                    }
                }
            }
            if (!localToArrIdx.isEmpty()) {
                int xorLim = Math.min(insns.size() - 3, unpackEnd + 25);
                for (int i = unpackEnd; i < xorLim; i++) {
                    AbstractInsnNode a = insns.get(i), b = insns.get(i + 1), c = insns.get(i + 2), d = insns.get(i + 3);
                    if (a instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                            && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)
                            && b instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD
                            && localToType.get(lv.var) == Type.LONG_TYPE
                            && c.getOpcode() == Opcodes.LXOR && d instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.LSTORE) {
                        return new KeyPrologue(List.of(localToArrIdx.get(lv.var)), List.of(64), List.of(0), true, sv.var, true, Set.of(lv.var));
                    }
                    if (a instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD
                            && localToType.get(lv.var) == Type.LONG_TYPE
                            && b instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                            && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)
                            && c.getOpcode() == Opcodes.LXOR && d instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.LSTORE) {
                        return new KeyPrologue(List.of(localToArrIdx.get(lv.var)), List.of(64), List.of(0), true, sv.var, true, Set.of(lv.var));
                    }
                }
                // Split LOR key inside Object[]
                List<Integer> splitSlots = new ArrayList<>(), splitWidths = new ArrayList<>(), splitOffsets = new ArrayList<>();
                Set<Integer> splitLocalVars = new HashSet<>();
                boolean sawLor = false, sawClassKeyXor = false;
                int curVar = -1, curShL = 0, curShR = 0;
                int splitLim = Math.min(insns.size(), unpackEnd + 55);
                for (int i = unpackEnd; i < splitLim; i++) {
                    AbstractInsnNode ins = insns.get(i);
                    int op = ins.getOpcode();
                    if ((op == Opcodes.ILOAD || op == Opcodes.LLOAD) && localToArrIdx.containsKey(((VarInsnNode) ins).var)) {
                        if (op == Opcodes.ILOAD && (i + 1 >= insns.size() || insns.get(i + 1).getOpcode() != Opcodes.I2L)) continue;
                        if (curVar >= 0 && !splitSlots.contains(localToArrIdx.get(curVar))) {
                            recordSplitVar(localToArrIdx.get(curVar), curShL, curShR, localToType.get(curVar), splitSlots, splitWidths, splitOffsets);
                            splitLocalVars.add(curVar);
                        }
                        curVar = ((VarInsnNode) ins).var; curShL = 0; curShR = 0;
                    } else if (curVar >= 0 && op == Opcodes.LSHL) {
                        Integer sh = (i > 0) ? ZkmLongKeyEngine.getIntConst(insns.get(i - 1)) : null;
                        if (sh != null) curShL = sh;
                    } else if (curVar >= 0 && op == Opcodes.LUSHR) {
                        Integer sh = (i > 0) ? ZkmLongKeyEngine.getIntConst(insns.get(i - 1)) : null;
                        if (sh != null) curShR = sh;
                    } else if (op == Opcodes.LOR) {
                        if (curVar >= 0 && !splitSlots.contains(localToArrIdx.get(curVar))) {
                            recordSplitVar(localToArrIdx.get(curVar), curShL, curShR, localToType.get(curVar), splitSlots, splitWidths, splitOffsets);
                            splitLocalVars.add(curVar);
                        }
                        sawLor = true; curVar = -1;
                    } else if (op == Opcodes.LSTORE) {
                        if (curVar >= 0 && !splitSlots.contains(localToArrIdx.get(curVar))) {
                            recordSplitVar(localToArrIdx.get(curVar), curShL, curShR, localToType.get(curVar), splitSlots, splitWidths, splitOffsets);
                            splitLocalVars.add(curVar);
                        }
                        if (sawLor && splitSlots.size() >= 2) {
                            return new KeyPrologue(splitSlots, splitWidths, splitOffsets, sawClassKeyXor, ((VarInsnNode) ins).var, true, splitLocalVars);
                        }
                        break;
                    } else if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                            && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)) {
                        if (curVar >= 0 && !splitSlots.contains(localToArrIdx.get(curVar))) {
                            recordSplitVar(localToArrIdx.get(curVar), curShL, curShR, localToType.get(curVar), splitSlots, splitWidths, splitOffsets);
                            splitLocalVars.add(curVar);
                            curVar = -1;
                        }
                        sawClassKeyXor = true;
                    }
                }
                // Fallback: single unboxed Long without classKey XOR
                for (Map.Entry<Integer, Type> e : localToType.entrySet()) {
                    if (e.getValue() == Type.LONG_TYPE) {
                        return new KeyPrologue(List.of(localToArrIdx.get(e.getKey())), List.of(64), List.of(0), false, e.getKey(), true, Set.of(e.getKey()));
                    }
                }
            }
            return null;
        }

        Map<Integer, Type> paramTypes = new LinkedHashMap<>();
        int slot = isStatic ? 0 : 1;
        for (Type t : argTypes) {
            int sort = t.getSort();
            if ((sort >= Type.CHAR && sort <= Type.INT) || sort == Type.LONG) paramTypes.put(slot, t);
            slot += t.getSize();
        }
        if (paramTypes.isEmpty()) return null;

        int scanLimit = Math.min(insns.size(), 45);

        for (int i = 0; i < Math.min(insns.size() - 3, 12); i++) {
            AbstractInsnNode a = insns.get(i), b = insns.get(i + 1), c = insns.get(i + 2), d = insns.get(i + 3);
            if (a instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                    && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)
                    && b instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD
                    && paramTypes.get(lv.var) == Type.LONG_TYPE
                    && c.getOpcode() == Opcodes.LXOR && d instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.LSTORE) {
                return new KeyPrologue(List.of(lv.var), List.of(64), List.of(0), true, sv.var);
            }
            if (a instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD
                    && paramTypes.get(lv.var) == Type.LONG_TYPE
                    && b instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                    && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)
                    && c.getOpcode() == Opcodes.LXOR && d instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.LSTORE) {
                return new KeyPrologue(List.of(lv.var), List.of(64), List.of(0), true, sv.var);
            }
        }

        List<Integer> splitSlots = new ArrayList<>(), splitWidths = new ArrayList<>(), splitOffsets = new ArrayList<>();
        boolean sawLor = false, sawClassKeyXor = false;
        int curVar = -1, curShL = 0, curShR = 0;

        for (int i = 0; i < scanLimit; i++) {
            AbstractInsnNode ins = insns.get(i);
            int op = ins.getOpcode();
            if ((op == Opcodes.ILOAD || op == Opcodes.LLOAD) && paramTypes.containsKey(((VarInsnNode) ins).var)) {
                if (op == Opcodes.ILOAD && (i + 1 >= insns.size() || insns.get(i + 1).getOpcode() != Opcodes.I2L)) continue;
                if (curVar >= 0 && !splitSlots.contains(curVar)) recordSplitVar(curVar, curShL, curShR, paramTypes.get(curVar), splitSlots, splitWidths, splitOffsets);
                curVar = ((VarInsnNode) ins).var; curShL = 0; curShR = 0;
            } else if (curVar >= 0 && op == Opcodes.LSHL) {
                Integer sh = (i > 0) ? ZkmLongKeyEngine.getIntConst(insns.get(i - 1)) : null;
                if (sh != null) curShL = sh;
            } else if (curVar >= 0 && op == Opcodes.LUSHR) {
                Integer sh = (i > 0) ? ZkmLongKeyEngine.getIntConst(insns.get(i - 1)) : null;
                if (sh != null) curShR = sh;
            } else if (op == Opcodes.LOR) {
                if (curVar >= 0 && !splitSlots.contains(curVar)) recordSplitVar(curVar, curShL, curShR, paramTypes.get(curVar), splitSlots, splitWidths, splitOffsets);
                sawLor = true; curVar = -1;
            } else if (op == Opcodes.LSTORE) {
                if (curVar >= 0 && !splitSlots.contains(curVar)) recordSplitVar(curVar, curShL, curShR, paramTypes.get(curVar), splitSlots, splitWidths, splitOffsets);
                if (sawLor && splitSlots.size() >= 2) return new KeyPrologue(splitSlots, splitWidths, splitOffsets, sawClassKeyXor, ((VarInsnNode) ins).var);
                break;
            } else if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                    && fi.owner.equals(owner) && fi.desc.equals("J") && classKeyFields.containsKey(owner + "." + fi.name)) {
                if (curVar >= 0 && !splitSlots.contains(curVar)) { recordSplitVar(curVar, curShL, curShR, paramTypes.get(curVar), splitSlots, splitWidths, splitOffsets); curVar = -1; }
                sawClassKeyXor = true;
            }
        }

        for (Map.Entry<Integer, Type> e : paramTypes.entrySet()) {
            if (e.getValue() == Type.LONG_TYPE) return new KeyPrologue(List.of(e.getKey()), List.of(64), List.of(0), false, e.getKey());
        }
        return null;
    }

    // ---- Forward & Backward Key Solving ----

    static void runForwardPropagation(
            Map<MethodKey, MethodNode> methodMap, Map<MethodKey, Set<MethodKey>> hierarchyTargets,
            Map<String, List<String>> subTypes, Map<String, List<String>> superTypes,
            Map<String, Long> classKeyFields, Map<String, Long> solvedKeys,
            Map<String, ClassDesInfo> desInfos, Map<String, LocalIndyDecoder> indyDecoders,
            Set<String> interfaces, Map<MethodKey, ParamState> paramStates, String zkmIface,
            Collection<MethodKey> initialSeeds) {

        Deque<MethodKey> worklist = new ArrayDeque<>();
        Set<MethodKey> inQueue = new HashSet<>();
        for (MethodKey mk : initialSeeds) {
            if (methodMap.containsKey(mk) && inQueue.add(mk)) worklist.add(mk);
        }

        while (!worklist.isEmpty()) {
            MethodKey mk = worklist.poll();
            inQueue.remove(mk);
            MethodNode mn = methodMap.get(mk);
            if (mn == null || mn.instructions.size() == 0) continue;

            ClassDesInfo des = desInfos.get(mk.owner);
            LocalIndyDecoder localIndy = indyDecoders.get(mk.owner);
            Long clinitKey = (mk.name.equals("<clinit>") || mk.name.equals("$jnicClinit")) ? solvedKeys.get(mk.owner + "." + mk.name + "()V") : null;
            ParamState ps = paramStates.get(mk);
            ConstInterpreter interp = new ConstInterpreter(classKeyFields, ps.asOverrides(mn), des) {
                @Override public ConstVal naryOperation(AbstractInsnNode insn, List<? extends ConstVal> values) {
                    if (clinitKey != null && insn instanceof MethodInsnNode mi
                            && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                        return ConstVal.ofLong(clinitKey);
                    }
                    return super.naryOperation(insn, values);
                }
            };

            Frame<ConstVal>[] frames;
            try { frames = analyzePruned(mk.owner, mn, interp); } catch (AnalyzerException ex) { continue; }

            AbstractInsnNode[] insns = mn.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                Frame<ConstVal> frame = frames[i];
                if (frame == null) continue;
                AbstractInsnNode ins = insns[i];

                if (ins instanceof MethodInsnNode mi) {
                    MethodKey target = new MethodKey(mi.owner, mi.name, mi.desc);
                    boolean isStatic = (mi.getOpcode() == Opcodes.INVOKESTATIC);
                    Collection<MethodKey> targets;
                    if (isStatic || mi.getOpcode() == Opcodes.INVOKESPECIAL) {
                        targets = methodMap.containsKey(target) ? List.of(target) : List.of();
                    } else {
                        Set<MethodKey> fam = hierarchyTargets.get(target);
                        if (fam == null) fam = resolveHierarchyForCall(mi.owner, mi.name, mi.desc, subTypes, superTypes, methodMap);
                        targets = fam;
                    }
                    if (targets.isEmpty()) continue;
                    Type[] argTypes = Type.getArgumentTypes(mi.desc);
                    propagateArgs(targets, isStatic, argTypes, frame, frame.getStackSize() - argTypes.length, paramStates, worklist, inQueue);
                } else if (ins instanceof InvokeDynamicInsnNode indy) {
                    if (indy.bsm.getOwner().equals(mk.owner) && des != null && localIndy != null
                            && des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc()) == BsmKind.MEMBER) {
                        ConstVal vK1 = frame.getStack(frame.getStackSize() - 2);
                        ConstVal vK2 = frame.getStack(frame.getStackSize() - 1);
                        if (vK1.isConst() && vK2.isConst()) {
                            try {
                                LocalIndyDecoder.ResolvedMember rm = localIndy.resolve(indy.name.charAt(0), vK1.val, vK2.val, interfaces);
                                if (!rm.isField) {
                                    boolean isStatic = (rm.opcode == Opcodes.INVOKESTATIC);
                                    Type[] argTypes = Type.getArgumentTypes(rm.desc);
                                    int stackBase = frame.getStackSize() - 2 - argTypes.length;
                                    MethodKey target = new MethodKey(rm.owner, rm.name, rm.desc);
                                    Collection<MethodKey> targets;
                                    if (isStatic || rm.opcode == Opcodes.INVOKESPECIAL) {
                                        targets = methodMap.containsKey(target) ? List.of(target) : List.of();
                                    } else {
                                        Set<MethodKey> fam = hierarchyTargets.get(target);
                                        if (fam == null) fam = resolveHierarchyForCall(rm.owner, rm.name, rm.desc, subTypes, superTypes, methodMap);
                                        targets = fam;
                                    }
                                    propagateArgs(targets, isStatic, argTypes, frame, stackBase, paramStates, worklist, inQueue);
                                }
                            } catch (Exception ignored) {}
                        }
                    } else if (indy.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")
                            && indy.bsmArgs != null && indy.bsmArgs.length >= 2 && indy.bsmArgs[1] instanceof Handle h) {
                        MethodKey tgt = new MethodKey(h.getOwner(), h.getName(), h.getDesc());
                        if (methodMap.containsKey(tgt)) {
                            Type[] capTypes = Type.getArgumentTypes(indy.desc);
                            propagateArgs(List.of(tgt), true, capTypes, frame, frame.getStackSize() - capTypes.length, paramStates, worklist, inQueue);
                        }
                    }
                }
            }
        }
    }

    static void propagateArgs(Collection<MethodKey> targets, boolean isStatic, Type[] argTypes,
            Frame<ConstVal> frame, int stackBase,
            Map<MethodKey, ParamState> paramStates, Deque<MethodKey> worklist, Set<MethodKey> inQueue) {
        if (stackBase < 0) return;
        for (MethodKey tgt : targets) {
            ParamState tps = paramStates.get(tgt);
            if (tps == null) continue;
            boolean changed = false;
            int slot = isStatic ? 0 : 1;
            for (int a = 0; a < argTypes.length; a++) {
                int sort = argTypes[a].getSort();
                if (argTypes[a].getDescriptor().equals("[Ljava/lang/Object;")) {
                    if (tps.mergeObjArr(frame.getStack(stackBase + a))) changed = true;
                } else if (sort >= Type.BOOLEAN && sort <= Type.LONG) {
                    if (tps.merge(slot, frame.getStack(stackBase + a))) changed = true;
                }
                slot += argTypes[a].getSize();
            }
            if (changed && inQueue.add(tgt)) worklist.add(tgt);
        }
    }

    static boolean injectRawCombinedIntoParams(MethodKey mk, MethodNode mn, KeyPrologue kp, long rawCombined,
            Map<MethodKey, ParamState> paramStates, Map<MethodKey, Set<MethodKey>> hierarchyTargets) {
        Collection<MethodKey> targets = hierarchyTargets.getOrDefault(mk, Set.of(mk));
        if (!targets.contains(mk)) { targets = new ArrayList<>(targets); targets.add(mk); }
        boolean anyChanged = false;
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        Map<Integer, Type> slotToType = new HashMap<>();
        int s = isStatic ? 0 : 1;
        for (Type t : Type.getArgumentTypes(mn.desc)) { slotToType.put(s, t); s += t.getSize(); }
        for (MethodKey tgt : targets) {
            ParamState ps = paramStates.get(tgt);
            if (ps == null) continue;
            for (int i = 0; i < kp.paramSlots.size(); i++) {
                int slot = kp.paramSlots.get(i), width = kp.bitWidths.get(i), offset = kp.bitOffsets.get(i);
                long part = (width == 64) ? rawCombined : ((rawCombined >>> offset) & ((1L << width) - 1L));
                if (kp.isObjArray) {
                    if (width == 32) part = (int) part;
                    else if (width == 16) part = (short) part;
                    else if (width == 8) part = (byte) part;
                    if (ps.forceObjArrConst(slot, part)) anyChanged = true;
                } else {
                    Type pt = slotToType.get(slot);
                    if (pt != null) {
                        if (pt.getSort() == Type.BYTE) part = (byte) part;
                        else if (pt.getSort() == Type.SHORT) part = (short) part;
                        else if (pt.getSort() == Type.CHAR) part = (char) part;
                        else if (pt.getSort() == Type.INT) part = (int) part;
                    }
                    if (ps.forceConst(slot, part)) anyChanged = true;
                }
            }
        }
        return anyChanged;
    }

    static Long solveCtxSymbolically(
            ClassNode cn, MethodNode mn, KeyPrologue kp,
            Map<String, Long> classKeyFields, Long classKey,
            ClassDesInfo des, LocalIndyDecoder localIndy,
            Map<MethodKey, MethodNode> methodMap, Map<MethodKey, Set<MethodKey>> hierarchyTargets,
            Map<String, List<String>> subTypes, Map<String, List<String>> superTypes,
            Map<MethodKey, ParamState> paramStates,
            Set<String> interfaces, Map<String, ClassNode> allClasses, String zkmIface, int maxProd) {

        Map<Integer, ConstVal> overrides = new HashMap<>();
        if (kp.isObjArray) {
            if (kp.paramSlots.size() == 1 && kp.bitWidths.get(0) == 64) {
                long initXor = (kp.xorsClassKey && classKey != null) ? classKey : 0L;
                int arrIdx = kp.paramSlots.get(0);
                ConstVal[] arr = new ConstVal[Math.max(arrIdx + 1, 32)];
                Arrays.fill(arr, ConstVal.TOP1);
                arr[arrIdx] = ConstVal.ofBoxedSymLong(initXor);
                int paramSlot = ((mn.access & Opcodes.ACC_STATIC) != 0) ? 0 : 1;
                overrides.put(paramSlot, ConstVal.ofObjArray(arr, false));
            }
        } else if (kp.paramSlots.size() == 1 && kp.bitWidths.get(0) == 64) {
            long initXor = (kp.xorsClassKey && classKey != null) ? classKey : 0L;
            overrides.put(kp.paramSlots.get(0), ConstVal.symLong(initXor));
        }
        ConstInterpreter interp = new ConstInterpreter(classKeyFields, overrides, des) {
            @Override public ConstVal copyOperation(AbstractInsnNode insn, ConstVal value) {
                if (kp.paramSlots.size() > 1 && insn instanceof VarInsnNode vi
                        && vi.getOpcode() == Opcodes.LSTORE && vi.var == kp.ctxLocalSlot) {
                    return ConstVal.symLong(0L);
                }
                return super.copyOperation(insn, value);
            }
        };

        Frame<ConstVal>[] frames;
        try { frames = analyzePruned(cn.name, mn, interp); } catch (AnalyzerException ex) { return null; }

        AbstractInsnNode[] insns = mn.instructions.toArray();

        // Strategy 1: Invert from any known callee parameter (both direct MethodInsn and Object[] args!)
        for (int i = 0; i < insns.length; i++) {
            Frame<ConstVal> frame = frames[i];
            if (frame == null || !(insns[i] instanceof MethodInsnNode mi)) continue;
            MethodKey target = new MethodKey(mi.owner, mi.name, mi.desc);
            boolean isStatic = (mi.getOpcode() == Opcodes.INVOKESTATIC);
            Collection<MethodKey> targets;
            if (isStatic || mi.getOpcode() == Opcodes.INVOKESPECIAL) {
                targets = methodMap.containsKey(target) ? List.of(target) : List.of();
            } else {
                Set<MethodKey> fam = hierarchyTargets.get(target);
                if (fam == null) fam = resolveHierarchyForCall(mi.owner, mi.name, mi.desc, subTypes, superTypes, methodMap);
                targets = fam;
            }
            Type[] argTypes = Type.getArgumentTypes(mi.desc);
            int nArgs = argTypes.length;
            int stackBase = frame.getStackSize() - nArgs;
            if (stackBase < 0) continue;

            for (MethodKey tgt : targets) {
                ParamState tps = paramStates.get(tgt);
                if (tps == null || (tps.consts.isEmpty() && tps.objArrConsts.isEmpty())) continue;
                int slot = isStatic ? 0 : 1;
                Map<Long, List<long[]>> slicesByXor = new HashMap<>();
                for (int a = 0; a < nArgs; a++) {
                    ConstVal av = frame.getStack(stackBase + a);
                    if (argTypes[a].getDescriptor().equals("[Ljava/lang/Object;") && av.isObjArray()) {
                        for (int k = 0; k < av.arr.length; k++) {
                            ConstVal ev = av.arr[k];
                            Long knownElem = tps.objArrConsts.get(k);
                            if (knownElem == null || ev == null) continue;
                            if (ev.kind == ConstVal.Kind.BOXED_SYM_LONG) {
                                long candCtx = knownElem ^ ev.val;
                                if (validateCtxCandidate(cn, mn, kp, candCtx, classKey, classKeyFields, des, localIndy, interfaces, allClasses)) return candCtx;
                            } else if (ev.kind == ConstVal.Kind.BOXED_SYM_SLICE) {
                                slicesByXor.computeIfAbsent(ev.val, kk -> new ArrayList<>()).add(new long[]{ev.shLeft, ev.shRight, knownElem});
                            }
                        }
                    } else {
                        Long knownParam = tps.consts.get(slot);
                        if (knownParam != null) {
                            if (av.isSymLong()) {
                                long candCtx = knownParam ^ av.val;
                                if (validateCtxCandidate(cn, mn, kp, candCtx, classKey, classKeyFields, des, localIndy, interfaces, allClasses)) return candCtx;
                            } else if (av.isSymSlice()) {
                                slicesByXor.computeIfAbsent(av.val, k -> new ArrayList<>()).add(new long[]{av.shLeft, av.shRight, knownParam});
                            }
                        }
                    }
                    slot += argTypes[a].getSize();
                }
                for (Map.Entry<Long, List<long[]>> e : slicesByXor.entrySet()) {
                    long xorMask = e.getKey(), acc = 0L, covered = 0L;
                    for (long[] sl : e.getValue()) {
                        int shL = (int) sl[0], shR = (int) sl[1];
                        int width = 64 - Math.max(shL, shR), bitOffset = shR - shL;
                        if (width <= 0 || bitOffset < 0 || bitOffset + width > 64) continue;
                        long mask = (width == 64) ? -1L : ((1L << width) - 1L);
                        acc |= (sl[2] & mask) << bitOffset;
                        covered |= mask << bitOffset;
                    }
                    if ((covered & 0x0000FFFFFFFFFFFFL) == 0x0000FFFFFFFFFFFFL) {
                        long candCtx = (acc ^ xorMask) & 0x0000FFFFFFFFFFFFL;
                        if (validateCtxCandidate(cn, mn, kp, candCtx, classKey, classKeyFields, des, localIndy, interfaces, allClasses)) return candCtx;
                    }
                }
            }
        }

        if (kp.isObjArray) {
            // Also check Strategy 1b: if an INDY call passes Object[] to a known callee!
        }
        // Strategy 1b: Invert from any known callee invoked via LocalIndy MEMBER indy
        if (des != null && localIndy != null) {
            for (int i = 0; i < insns.length; i++) {
                Frame<ConstVal> frame = frames[i];
                if (frame == null || !(insns[i] instanceof InvokeDynamicInsnNode indy)) continue;
                if (indy.bsm.getOwner().equals(cn.name)
                        && des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc()) == BsmKind.MEMBER) {
                    ConstVal vK1 = frame.getStack(frame.getStackSize() - 2);
                    ConstVal vK2 = frame.getStack(frame.getStackSize() - 1);
                    if (vK1.isConst() && vK2.isSymLong()) {
                        List<Long> cands = localIndy.solveK2FromIndy(indy.name.charAt(0), indy.desc, vK1.val, interfaces, allClasses, maxProd);
                        List<Long> valid = new ArrayList<>();
                        for (long k2Cand : cands) {
                            long candCtx = k2Cand ^ vK2.val;
                            if (validateCtxCandidate(cn, mn, kp, candCtx, classKey, classKeyFields, des, localIndy, interfaces, allClasses)) {
                                valid.add(candCtx);
                            }
                        }
                        if (valid.size() == 1) return valid.get(0);
                    }
                }
            }
        }
        return null;
    }

    static boolean validateCtxCandidate(
            ClassNode cn, MethodNode mn, KeyPrologue kp, long candCtx, Long classKey,
            Map<String, Long> classKeyFields, ClassDesInfo des, LocalIndyDecoder localIndy,
            Set<String> interfaces, Map<String, ClassNode> allClasses) {
        if ((candCtx >>> 48) != 0L) return false;
        Map<Integer, ConstVal> overrides = new HashMap<>();
        if (kp.isObjArray) {
            if (kp.paramSlots.size() == 1 && kp.bitWidths.get(0) == 64) {
                long raw = (kp.xorsClassKey && classKey != null) ? (candCtx ^ classKey) : candCtx;
                int arrIdx = kp.paramSlots.get(0);
                ConstVal[] arr = new ConstVal[Math.max(arrIdx + 1, 32)];
                Arrays.fill(arr, ConstVal.TOP1);
                arr[arrIdx] = ConstVal.ofBoxedLong(raw);
                int paramSlot = ((mn.access & Opcodes.ACC_STATIC) != 0) ? 0 : 1;
                overrides.put(paramSlot, ConstVal.ofObjArray(arr, false));
            }
        } else if (kp.paramSlots.size() == 1 && kp.bitWidths.get(0) == 64) {
            long raw = (kp.xorsClassKey && classKey != null) ? (candCtx ^ classKey) : candCtx;
            overrides.put(kp.paramSlots.get(0), ConstVal.ofLong(raw));
        }
        ConstInterpreter interp = new ConstInterpreter(classKeyFields, overrides, des) {
            @Override public ConstVal copyOperation(AbstractInsnNode insn, ConstVal value) {
                if (kp.paramSlots.size() > 1 && insn instanceof VarInsnNode vi
                        && vi.getOpcode() == Opcodes.LSTORE && vi.var == kp.ctxLocalSlot) {
                    return ConstVal.ofLong(candCtx);
                }
                return super.copyOperation(insn, value);
            }
        };
        Frame<ConstVal>[] frames;
        try { frames = analyzePruned(cn.name, mn, interp); } catch (AnalyzerException ex) { return false; }

        AbstractInsnNode[] insns = mn.instructions.toArray();
        int checked = 0;
        for (int i = 0; i < insns.length; i++) {
            Frame<ConstVal> frame = frames[i];
            if (frame == null || !(insns[i] instanceof InvokeDynamicInsnNode indy)) continue;
            if (!indy.bsm.getOwner().equals(cn.name) || des == null) continue;
            BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
            if (kind == null) continue;

            if (kind == BsmKind.STRING) {
                if (!des.hasAij) return false;
                ConstVal vIdx = frame.getStack(frame.getStackSize() - 2);
                ConstVal vKey = frame.getStack(frame.getStackSize() - 1);
                if (!vKey.isConst()) continue; // skip flattened-state-dependent sites
                int[] idxs = vIdx.isConst() ? new int[]{(int) vIdx.val} : (vIdx.kind == ConstVal.Kind.INT_SET ? vIdx.intSet : null);
                if (idxs == null) continue;
                for (int idx : idxs) {
                    int slot = (idx ^ (int) (vKey.val & 32767L)) ^ des.slotXor;
                    if (slot < 0 || slot >= des.encryptedArray.length) return false;
                    try { ZkmDesHelper.decryptString(des.encryptedArray[slot], vKey.val); checked++; }
                    catch (Exception ex) { return false; }
                }
            } else if (kind == BsmKind.INT || kind == BsmKind.LONG) {
                NumTableInfo nti = (kind == BsmKind.LONG) ? des.longTable : des.intTable;
                if (nti == null) return false;
                ConstVal vIdx = frame.getStack(frame.getStackSize() - 2);
                ConstVal vKey = frame.getStack(frame.getStackSize() - 1);
                if (!vIdx.isConst() || !vKey.isConst()) continue; // skip flattened-state-dependent sites
                int slot = ((int) vIdx.val ^ (int) (vKey.val & 32767L)) ^ nti.slotXor;
                if (slot < 0 || slot >= nti.table.length) return false;
                checked++;
            } else if (kind == BsmKind.MEMBER && localIndy != null) {
                ConstVal vK1 = frame.getStack(frame.getStackSize() - 2);
                ConstVal vK2 = frame.getStack(frame.getStackSize() - 1);
                if (!vK1.isConst() || !vK2.isConst()) continue; // skip flattened-state-dependent sites
                try {
                    LocalIndyDecoder.ResolvedMember rm = localIndy.resolve(indy.name.charAt(0), vK1.val, vK2.val, interfaces);
                    if (rm.owner.isEmpty() || rm.name.isEmpty()) return false;
                    checked++;
                } catch (Exception ex) { return false; }
            }
        }
        return checked > 0;
    }

    static boolean trialHasZeroFailures(
            ClassNode cn, MethodNode mn, ClassDesInfo des, LocalIndyDecoder localIndy,
            Map<String, Long> classKeyFields, Map<String, Long> solvedKeys, ParamState trial,
            Set<String> interfaces, String zkmIface) {
        Long clinitKey = (mn.name.equals("<clinit>") || mn.name.equals("$jnicClinit")) ? solvedKeys.get(cn.name + "." + mn.name + "()V") : null;
        ConstInterpreter interp = new ConstInterpreter(classKeyFields, trial.asOverrides(mn), des) {
            @Override public ConstVal naryOperation(AbstractInsnNode insn, List<? extends ConstVal> values) {
                if (clinitKey != null && insn instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J"))
                    return ConstVal.ofLong(clinitKey);
                return super.naryOperation(insn, values);
            }
        };
        Frame<ConstVal>[] frames;
        try { frames = analyzePruned(cn.name, mn, interp); } catch (AnalyzerException ex) { return true; }
        AbstractInsnNode[] insns = mn.instructions.toArray();
        for (int i = 0; i < insns.length; i++) {
            if (frames[i] == null || !(insns[i] instanceof InvokeDynamicInsnNode indy)) continue;
            if (!indy.bsm.getOwner().equals(cn.name)) continue;
            BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
            if (kind == BsmKind.STRING && des.hasAij) {
                ConstVal vIdx = frames[i].getStack(frames[i].getStackSize() - 2);
                ConstVal vKey = frames[i].getStack(frames[i].getStackSize() - 1);
                if (!vKey.isConst()) continue;
                int[] idxs = vIdx.isConst() ? new int[]{(int) vIdx.val} : (vIdx.kind == ConstVal.Kind.INT_SET ? vIdx.intSet : null);
                if (idxs == null) continue;
                for (int idx : idxs) {
                    int slot = (idx ^ (int) (vKey.val & 32767L)) ^ des.slotXor;
                    if (slot < 0 || slot >= des.encryptedArray.length) return false;
                    try { ZkmDesHelper.decryptString(des.encryptedArray[slot], vKey.val); } catch (Exception ex) { return false; }
                }
            } else if (kind == BsmKind.INT || kind == BsmKind.LONG) {
                NumTableInfo nti = (kind == BsmKind.LONG) ? des.longTable : des.intTable;
                if (nti == null) continue;
                ConstVal vIdx = frames[i].getStack(frames[i].getStackSize() - 2);
                ConstVal vKey = frames[i].getStack(frames[i].getStackSize() - 1);
                if (!vIdx.isConst() || !vKey.isConst()) continue;
                int slot = ((int) vIdx.val ^ (int) (vKey.val & 32767L)) ^ nti.slotXor;
                if (slot < 0 || slot >= nti.table.length) return false;
            } else if (kind == BsmKind.MEMBER && localIndy != null) {
                ConstVal vK1 = frames[i].getStack(frames[i].getStackSize() - 2);
                ConstVal vK2 = frames[i].getStack(frames[i].getStackSize() - 1);
                if (!vK1.isConst() || !vK2.isConst()) continue;
                try {
                    LocalIndyDecoder.ResolvedMember rm = localIndy.resolve(indy.name.charAt(0), vK1.val, vK2.val, interfaces);
                    if (rm.owner.isEmpty() || rm.name.isEmpty()) return false;
                } catch (Exception ex) { return false; }
            }
        }
        return true;
    }

    static boolean hasUnresolvedIndyOrNeedsKey(
            ClassNode cn, MethodNode mn, ClassDesInfo des, LocalIndyDecoder localIndy,
            Map<String, Long> classKeyFields, Map<String, Long> solvedKeys, ParamState ps, String zkmIface) {
        boolean hasZkmIndy = false;
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name)) {
                hasZkmIndy = true; break;
            }
        }
        if (!hasZkmIndy) {
            KeyPrologue kp = detectKeyPrologue(cn.name, mn, classKeyFields);
            if (kp == null) return false;
            if (kp.isObjArray) {
                for (int idx : kp.paramSlots) if (!ps.objArrConsts.containsKey(idx) && !ps.objArrTops.contains(idx)) return true;
            } else {
                for (int slot : kp.paramSlots) if (!ps.consts.containsKey(slot) && !ps.tops.contains(slot)) return true;
            }
            return false;
        }
        Long clinitKey = (mn.name.equals("<clinit>") || mn.name.equals("$jnicClinit")) ? solvedKeys.get(cn.name + "." + mn.name + "()V") : null;
        ConstInterpreter interp = new ConstInterpreter(classKeyFields, ps.asOverrides(mn), des) {
            @Override public ConstVal naryOperation(AbstractInsnNode insn, List<? extends ConstVal> values) {
                if (clinitKey != null && insn instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J"))
                    return ConstVal.ofLong(clinitKey);
                return super.naryOperation(insn, values);
            }
        };
        try {
            Frame<ConstVal>[] frames = analyzePruned(cn.name, mn, interp);
            AbstractInsnNode[] insns = mn.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                if (frames[i] == null || !(insns[i] instanceof InvokeDynamicInsnNode indy)) continue;
                if (indy.bsm.getOwner().equals(cn.name)) {
                    ConstVal vKey = frames[i].getStack(frames[i].getStackSize() - 1);
                    if (!vKey.isConst()) return true;
                }
            }
        } catch (AnalyzerException ex) { return false; }
        return false;
    }

    static Map<MethodKey, Set<MethodKey>> buildHierarchyFamilies(
            Map<MethodKey, MethodNode> methodMap, Map<String, List<String>> subTypes, Map<String, List<String>> superTypes) {
        Map<MethodKey, Set<MethodKey>> hierarchyTargets = new HashMap<>();
        for (MethodKey mk : methodMap.keySet()) {
            MethodNode mn = methodMap.get(mk);
            if ((mn.access & Opcodes.ACC_STATIC) != 0 || mk.name.equals("<init>") || mk.name.equals("<clinit>")) continue;
            hierarchyTargets.put(mk, resolveHierarchyForCall(mk.owner, mk.name, mk.desc, subTypes, superTypes, methodMap));
        }
        return hierarchyTargets;
    }

    static Set<MethodKey> resolveHierarchyForCall(String owner, String name, String desc,
            Map<String, List<String>> subTypes, Map<String, List<String>> superTypes, Map<MethodKey, MethodNode> methodMap) {
        Set<MethodKey> out = new HashSet<>();
        Set<String> vis = new HashSet<>();
        Deque<String> q = new ArrayDeque<>();
        q.add(owner); vis.add(owner);
        while (!q.isEmpty()) {
            String cur = q.poll();
            MethodKey c = new MethodKey(cur, name, desc);
            if (methodMap.containsKey(c)) out.add(c);
            for (String s : subTypes.getOrDefault(cur, List.of())) if (vis.add(s)) q.add(s);
        }
        vis.clear(); q.add(owner); vis.add(owner);
        while (!q.isEmpty()) {
            String cur = q.poll();
            MethodKey c = new MethodKey(cur, name, desc);
            if (methodMap.containsKey(c)) out.add(c);
            for (String s : superTypes.getOrDefault(cur, List.of())) if (vis.add(s)) q.add(s);
        }
        return out;
    }

    static void printStats(
            List<ClassNode> obfClasses, Map<String, ClassDesInfo> desInfos,
            Map<String, Long> classKeyFields, Map<String, Long> solvedKeys,
            Map<String, LocalIndyDecoder> indyDecoders, Set<String> interfaces,
            Map<MethodKey, ParamState> paramStates, String zkmIface) {
        int strOk = 0, strBranchOk = 0, strUnres = 0, strFail = 0;
        int numOk = 0, numUnres = 0, numFail = 0;
        int indyOk = 0, indyUnres = 0, indyFail = 0;
        for (ClassNode cn : obfClasses) {
            ClassDesInfo des = desInfos.get(cn.name);
            LocalIndyDecoder localIndy = indyDecoders.get(cn.name);
            if (des == null && localIndy == null) continue;
            for (MethodNode mn : cn.methods) {
                if (mn.instructions.size() == 0) continue;
                MethodKey mk = new MethodKey(cn.name, mn.name, mn.desc);
                Long clinitKey = (mk.name.equals("<clinit>") || mk.name.equals("$jnicClinit")) ? solvedKeys.get(mk.owner + "." + mk.name + "()V") : null;
                ConstInterpreter interp = new ConstInterpreter(classKeyFields, paramStates.get(mk).asOverrides(mn), des) {
                    @Override public ConstVal naryOperation(AbstractInsnNode insn, List<? extends ConstVal> values) {
                        if (clinitKey != null && insn instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J"))
                            return ConstVal.ofLong(clinitKey);
                        return super.naryOperation(insn, values);
                    }
                };
                Frame<ConstVal>[] frames;
                try { frames = analyzePruned(cn.name, mn, interp); } catch (AnalyzerException ex) { continue; }
                AbstractInsnNode[] insns = mn.instructions.toArray();
                for (int i = 0; i < insns.length; i++) {
                    if (frames[i] == null || !(insns[i] instanceof InvokeDynamicInsnNode indy)) continue;
                    if (!indy.bsm.getOwner().equals(cn.name) || des == null) continue;
                    BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
                    if (kind == BsmKind.STRING) {
                        ConstVal vIdx = frames[i].getStack(frames[i].getStackSize() - 2);
                        ConstVal vKey = frames[i].getStack(frames[i].getStackSize() - 1);
                        if (!vKey.isConst() || (!vIdx.isConst() && vIdx.kind != ConstVal.Kind.INT_SET)) { strUnres++; continue; }
                        int[] idxs = vIdx.isConst() ? new int[]{(int) vIdx.val} : vIdx.intSet;
                        try {
                            for (int idx : idxs) {
                                int slot = (idx ^ (int) (vKey.val & 32767L)) ^ des.slotXor;
                                ZkmDesHelper.decryptString(des.encryptedArray[slot], vKey.val);
                            }
                            if (vIdx.isConst()) strOk++; else strBranchOk++;
                        } catch (Exception ex) { strFail++; }
                    } else if (kind == BsmKind.INT || kind == BsmKind.LONG) {
                        NumTableInfo nti = (kind == BsmKind.LONG) ? des.longTable : des.intTable;
                        ConstVal vIdx = frames[i].getStack(frames[i].getStackSize() - 2);
                        ConstVal vKey = frames[i].getStack(frames[i].getStackSize() - 1);
                        if (nti == null || !vIdx.isConst() || !vKey.isConst()) { numUnres++; continue; }
                        int slot = ((int) vIdx.val ^ (int) (vKey.val & 32767L)) ^ nti.slotXor;
                        if (slot >= 0 && slot < nti.table.length) numOk++; else numFail++;
                    } else if (kind == BsmKind.MEMBER && localIndy != null) {
                        ConstVal vK1 = frames[i].getStack(frames[i].getStackSize() - 2);
                        ConstVal vK2 = frames[i].getStack(frames[i].getStackSize() - 1);
                        if (!vK1.isConst() || !vK2.isConst()) { indyUnres++; continue; }
                        try { localIndy.resolve(indy.name.charAt(0), vK1.val, vK2.val, interfaces); indyOk++; }
                        catch (Exception ex) { indyFail++; }
                    }
                }
            }
        }
        System.out.printf("  STR:  ok=%d+%d / %d (unres=%d, fail=%d)%n", strOk, strBranchOk, strOk + strBranchOk + strUnres + strFail, strUnres, strFail);
        System.out.printf("  NUM:  ok=%d / %d (unres=%d, fail=%d)%n", numOk, numOk + numUnres + numFail, numUnres, numFail);
        System.out.printf("  INDY: ok=%d / %d (unres=%d, fail=%d)%n", indyOk, indyOk + indyUnres + indyFail, indyUnres, indyFail);
    }
}
