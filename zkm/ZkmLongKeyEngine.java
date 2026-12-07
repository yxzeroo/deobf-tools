import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure static reimplementation of ZKM's Long-Key bit-permutation lookup engine
 * with topological key-chaining resolution.
 *
 * Parses bytecode constants from the node class (ZKM node class)
 * and table class (ZKM table class) via ASM without ever loading
 * or executing any target bytecode.
 */
public class ZkmLongKeyEngine {

    private static final long[] BIT_MASKS = new long[64];
    static {
        for (int i = 0; i < 64; i++) BIT_MASKS[i] = 1L << i;
    }

    public static final class Node {
        public long val;
        public long d;
        public int[] shifts;
        public Node next;

        public Node(long val, int[] shifts) {
            this.val = val;
            this.shifts = shifts;
        }

        public long permute(int low, int high) {
            return permuteBits(this.val, low, high, this.shifts);
        }

        boolean lte56_63(Node other) {
            if (this == other) return true;
            return (this.permute(56, 63) - other.permute(56, 63)) <= 0L;
        }

        @Override
        public int hashCode() {
            return (int) permute(0, 7);
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Node other)) return false;
            return this.permute(0, 55) == other.permute(0, 55);
        }

        void appendChain(Node target) {
            if (this == target) return;
            if (this.next == null) {
                this.next = target;
            } else {
                this.next.appendChain(target);
            }
        }
    }

    public static final class CallSite {
        public final String id;
        public final long k1, k2, k3;
        public boolean solved;
        public long result;

        public CallSite(String id, long k1, long k2, long k3) {
            this.id = id;
            this.k1 = k1;
            this.k2 = k2;
            this.k3 = k3;
        }
    }

    private int h = 50;
    private int n = 12;
    private int l = 128;
    private int iLimit = 0;
    private int[] currentE;
    private int[] tableG;
    private Node tableNext;
    private final ArrayList<Node> f = new ArrayList<>();
    private final ConcurrentHashMap<Object, Object> map = new ConcurrentHashMap<>();
    private static final Object SELF_SENTINEL = new Object();
    private static final Object MAP_SENTINEL = new Object();

    public static long permuteBits(long val, int low, int high, int[] shifts) {
        long acc = 0L;
        for (int idx = 0; idx < 64; idx++) {
            long bit = val & BIT_MASKS[idx];
            if (bit != 0L) {
                int sh = shifts[idx];
                if (sh > 0) {
                    bit >>>= sh;
                } else if (sh < 0) {
                    bit <<= (-sh);
                }
                acc |= bit;
            }
        }
        long res = acc;
        int shL = 63 - high;
        if (shL > 0) res <<= shL;
        int shR = low + 63 - high;
        if (shR > 0) res >>>= shR;
        return res;
    }

    public ZkmLongKeyEngine(ClassNode nodeCls, ClassNode tableCls) {
        Map<String, MethodNode> nodeMethods = new HashMap<>();
        for (MethodNode m : nodeCls.methods) nodeMethods.put(m.name + m.desc, m);
        Map<String, MethodNode> tableMethods = new HashMap<>();
        for (MethodNode m : tableCls.methods) tableMethods.put(m.name + m.desc, m);

        // 1. Parse h, n, l and a0..aN call order from nodeCls.<clinit>
        MethodNode nodeClinit = nodeMethods.get("<clinit>()V");
        List<String> aInits = new ArrayList<>();
        List<Integer> clinitInts = new ArrayList<>();
        for (AbstractInsnNode insn : nodeClinit.instructions) {
            Integer iv = getIntConst(insn);
            if (iv != null) {
                clinitInts.add(iv);
            } else if (insn instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC && fi.desc.equals("I")) {
                if (!clinitInts.isEmpty()) {
                    int v = clinitInts.get(clinitInts.size() - 1);
                    if (fi.name.equals("h")) h = v;
                    else if (fi.name.equals("n")) n = v;
                    else if (fi.name.equals("l")) l = v;
                }
            } else if (insn instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                    && mi.owner.equals(nodeCls.name) && mi.desc.equals("()V") && mi.name.startsWith("a")) {
                aInits.add(mi.name + mi.desc);
            }
        }

        // 2. Replay a0, a1, ...
        for (String mkey : aInits) {
            replayAInit(nodeMethods.get(mkey));
        }
        iLimit = f.size();
        sortF();

        // 3. Parse tableCls.<init>() -> b0..bN order + g[64]
        MethodNode tableInit = tableMethods.get("<init>()V");
        List<String> bInits = new ArrayList<>();
        for (AbstractInsnNode insn : tableInit.instructions) {
            if (insn instanceof MethodInsnNode mi && mi.owner.equals(tableCls.name) && mi.desc.equals("()V")) {
                bInits.add(mi.name + mi.desc);
            }
        }
        for (String mkey : bInits) {
            replayBInit(tableMethods.get(mkey), nodeCls.name);
        }
        tableG = extractLastIntArray64(tableInit);

        // 4. nodeCls.a(tableCls) -> iLimit = f.size(); sortF(); tableCls.d()
        iLimit = f.size();
        sortF();

        MethodNode tableD = tableMethods.get("d()V");
        for (AbstractInsnNode insn : tableD.instructions) {
            if (insn instanceof MethodInsnNode mi && mi.owner.equals(tableCls.name) && mi.desc.equals("()V")) {
                replayCInit(tableMethods.get(mi.name + mi.desc), nodeCls.name);
            }
        }

        // 5. nodeCls.b(tableCls) -> sortF(); currentE = new int[64] {...}; tableCls.c()
        sortF();
        MethodNode nodeB = nodeMethods.get("b(L" + tableCls.name + ";)V");
        currentE = extractLastIntArray64(nodeB);

        MethodNode tableC = tableMethods.get("c()V");
        for (AbstractInsnNode insn : tableC.instructions) {
            if (insn instanceof MethodInsnNode mi && mi.owner.equals(tableCls.name) && mi.desc.equals("()V")) {
                replayDInit(tableMethods.get(mi.name + mi.desc), nodeCls.name);
            }
        }
    }

    public int nodeCount() { return f.size(); }
    public int mapCount() { return map.size(); }

    /**
     * Resolve all LongKey call sites in topological order, faithfully reproducing
     * ZKM's chain-unlock mutations (`node.a(k3)` and `map.put(n2, n1)`).
     */
    public Map<String, Long> solveAll(List<CallSite> sites) {
        // Ensure deterministic intra-class order (<clinit> first, then a, b, c...)
        sites.sort(Comparator.comparing((CallSite c) -> !c.id.contains(".<clinit>")).thenComparing(c -> c.id));
        Map<String, Long> solved = new LinkedHashMap<>();
        // First unlock all sites present in map via topological waves
        while (true) {
            int waveCount = 0;
            for (CallSite cs : sites) {
                if (cs.solved) continue;
                Node n1 = new Node(cs.k1, currentE);
                Object found = map.get(n1);
                if (found instanceof Node vn) {
                    Node n2 = new Node(cs.k2, currentE);
                    map.put(n2, n1);
                    cs.result = fireNodeA(vn, cs.k3);
                    cs.solved = true;
                    solved.put(cs.id, cs.result);
                    waveCount++;
                } else if (found == SELF_SENTINEL) {
                    Node n2 = new Node(cs.k2, currentE);
                    map.put(n2, n1);
                    cs.result = fireTableA(cs.k3);
                    cs.solved = true;
                    solved.put(cs.id, cs.result);
                    waveCount++;
                }
            }
            if (waveCount == 0) break;
        }
        // Any remaining site legitimately maps to null -> tableCls.a(k3) (lookupC(k3))
        for (CallSite cs : sites) {
            if (cs.solved) continue;
            Node n1 = new Node(cs.k1, currentE);
            Node n2 = new Node(cs.k2, currentE);
            Object found = map.get(n1);
            map.put(n2, n1);
            if (found instanceof Node vn) {
                cs.result = fireNodeA(vn, cs.k3);
            } else {
                cs.result = fireTableA(cs.k3);
            }
            cs.solved = true;
            solved.put(cs.id, cs.result);
        }
        return solved;
    }

    private long fireNodeA(Node node, long arg) {
        long ret = node.permute(8, 55);
        node.val = node.val ^ (arg ^ node.d);
        if (node.next != null) {
            fireNodeA(node.next, arg);
        }
        return ret;
    }

    private long fireTableA(long arg) {
        Node node = lookupC(arg);
        long ret = fireNodeA(node, arg);
        System.arraycopy(tableG, 0, node.shifts, 0, 64);
        if (tableNext != null) {
            fireNodeA(tableNext, arg);
        }
        return ret;
    }

    private Node lookupC(long val) {
        int idx = (int) permuteBits(val, h, 63, currentE);
        if (idx < iLimit) {
            return f.get(idx);
        }
        if (f.size() % l == 0) {
            currentE = currentE.clone();
        }
        Node node = new Node(val, currentE);
        f.add(node);
        return node;
    }

    private void sortF() {
        ArrayList<Node> copy = new ArrayList<>(f);
        mergeSort(0, f.size() - 1, f, copy, 0);
    }

    private void mergeSort(int lo, int hi, ArrayList<Node> arr, ArrayList<Node> aux, int depth) {
        if (lo < hi) {
            int mid = lo + (hi - lo) / 2;
            depth++;
            if (depth < n) {
                mergeSort(lo, mid, arr, aux, depth);
                mergeSort(mid + 1, hi, arr, aux, depth);
            }
            merge(lo, mid, hi, arr, aux);
        }
    }

    private void merge(int lo, int mid, int hi, ArrayList<Node> arr, ArrayList<Node> aux) {
        int i = lo;
        int j = mid + 1;
        for (int k = lo; k <= hi; k++) aux.set(k, arr.get(k));
        int dst = lo;
        while (i <= mid && j <= hi) {
            if (aux.get(i).lte56_63(aux.get(j))) {
                arr.set(dst++, aux.get(i++));
            } else {
                arr.set(dst++, aux.get(j++));
            }
        }
        while (i <= mid) arr.set(dst++, aux.get(i++));
    }

    private void replayAInit(MethodNode mn) {
        int[] buildingArr = null;
        int lastIdx = 0, lastVal = 0, intPhase = 0;

        for (AbstractInsnNode insn : mn.instructions) {
            int op = insn.getOpcode();
            if (op == Opcodes.NEWARRAY && ((IntInsnNode) insn).operand == Opcodes.T_INT) {
                buildingArr = new int[64];
                intPhase = 0;
            } else if (buildingArr != null && op == Opcodes.IASTORE) {
                buildingArr[lastIdx] = lastVal;
                intPhase = 0;
            } else if (buildingArr != null && op == Opcodes.PUTSTATIC && ((FieldInsnNode) insn).name.equals("e")) {
                currentE = buildingArr;
            } else if (insn instanceof MethodInsnNode mi && mi.name.equals("clone")) {
                buildingArr = null;
                currentE = currentE.clone();
            } else if (buildingArr != null) {
                Integer iv = getIntConst(insn);
                if (iv != null) {
                    if (intPhase == 0) { lastIdx = iv; intPhase = 1; }
                    else { lastVal = iv; intPhase = 2; }
                } else if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Long lv) {
                    buildingArr = null;
                    f.add(new Node(lv, currentE));
                }
            } else if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Long lv) {
                f.add(new Node(lv, currentE));
            }
        }
    }

    private void replayBInit(MethodNode mn, String nodeClsName) {
        Deque<Object> objStack = new ArrayDeque<>();
        LongStack eval = new LongStack();
        for (AbstractInsnNode insn : mn.instructions) {
            if (eval.step(insn)) continue;
            int op = insn.getOpcode();
            if (op == Opcodes.ALOAD && ((VarInsnNode) insn).var == 0) {
                objStack.push(SELF_SENTINEL);
            } else if (op == Opcodes.GETFIELD && ((FieldInsnNode) insn).name.equals("b")) {
                objStack.pop();
                objStack.push(MAP_SENTINEL);
            } else if (op == Opcodes.DUP) {
                objStack.push(objStack.peek());
            } else if (op == Opcodes.POP) {
                objStack.pop();
            } else if (insn instanceof MethodInsnNode mi) {
                if (mi.owner.equals(nodeClsName) && mi.name.equals("c") && mi.desc.startsWith("(J)")) {
                    objStack.push(lookupC(eval.popLong()));
                } else if (mi.name.equals("put")) {
                    Object v = objStack.pop();
                    Object k = objStack.pop();
                    objStack.pop();
                    map.put(k, v);
                    objStack.push(MAP_SENTINEL);
                }
            }
        }
    }

    private void replayCInit(MethodNode mn, String nodeClsName) {
        int[] targetArr = null;
        int intPhase = 0, lastIdx = 0, lastVal = 0;
        LongStack eval = new LongStack();

        for (AbstractInsnNode insn : mn.instructions) {
            int op = insn.getOpcode();
            if (targetArr == null) {
                if (eval.step(insn)) continue;
                if (insn instanceof MethodInsnNode mi && mi.owner.equals(nodeClsName) && mi.name.equals("c")) {
                    targetArr = lookupC(eval.popLong()).shifts;
                    intPhase = 0;
                }
            } else {
                if (op == Opcodes.IASTORE) {
                    targetArr[lastIdx] = lastVal;
                    intPhase = 0;
                } else if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Long) {
                    targetArr = null;
                    eval.clear();
                    eval.step(insn);
                } else if (insn instanceof MethodInsnNode mi && mi.owner.equals(nodeClsName) && mi.name.equals("c")) {
                    targetArr = lookupC(eval.popLong()).shifts;
                    intPhase = 0;
                } else if (op == Opcodes.I2L) {
                    targetArr = null;
                    eval.clear();
                    eval.pushInt(lastIdx);
                    eval.step(insn);
                } else {
                    Integer iv = getIntConst(insn);
                    if (iv != null) {
                        if (intPhase == 0) { lastIdx = iv; intPhase = 1; }
                        else { lastVal = iv; intPhase = 2; }
                    }
                }
            }
        }
    }

    private void replayDInit(MethodNode mn, String nodeClsName) {
        LongStack eval = new LongStack();
        Deque<Object> nodeStack = new ArrayDeque<>();
        for (AbstractInsnNode insn : mn.instructions) {
            if (eval.step(insn)) continue;
            int op = insn.getOpcode();
            if (op == Opcodes.ALOAD && ((VarInsnNode) insn).var == 0) {
                nodeStack.push(SELF_SENTINEL);
            } else if (insn instanceof MethodInsnNode mi) {
                if (mi.owner.equals(nodeClsName) && mi.name.equals("c") && mi.desc.startsWith("(J)")) {
                    nodeStack.push(lookupC(eval.popLong()));
                } else if (mi.name.equals("a") && mi.desc.endsWith(")V")) {
                    Object arg = nodeStack.pop();
                    Object recv = nodeStack.pop();
                    if (recv instanceof Node r && arg instanceof Node a) {
                        r.appendChain(a);
                    } else if (recv == SELF_SENTINEL && arg instanceof Node a) {
                        if (tableNext == null) tableNext = a;
                        else tableNext.appendChain(a);
                    }
                } else if (mi.name.equals("b") && mi.desc.equals("(J)V")) {
                    long dVal = eval.popLong();
                    Object recv = nodeStack.pop();
                    if (recv instanceof Node r) {
                        r.d = dVal;
                    }
                }
            }
        }
    }

    private static int[] extractLastIntArray64(MethodNode mn) {
        int[] arr = null;
        int phase = 0, idx = 0, val = 0;
        for (AbstractInsnNode insn : mn.instructions) {
            int op = insn.getOpcode();
            if (op == Opcodes.NEWARRAY && ((IntInsnNode) insn).operand == Opcodes.T_INT) {
                arr = new int[64];
                phase = 0;
            } else if (arr != null && op == Opcodes.IASTORE) {
                arr[idx] = val;
                phase = 0;
            } else if (arr != null) {
                Integer iv = getIntConst(insn);
                if (iv != null) {
                    if (phase == 0) { idx = iv; phase = 1; }
                    else { val = iv; phase = 2; }
                }
            }
        }
        if (arr == null) throw new IllegalStateException("No int[64] found in " + mn.name);
        return arr;
    }

    public static Integer getIntConst(AbstractInsnNode insn) {
        int op = insn.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return op - Opcodes.ICONST_0;
        if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) return ((IntInsnNode) insn).operand;
        if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Integer iv) return iv;
        return null;
    }

    public static long[] findLongKeyCall(MethodNode mn, String nodeCls) {
        List<Long> longs = new ArrayList<>();
        boolean sawCall = false;
        for (AbstractInsnNode insn : mn.instructions) {
            if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Long lv) {
                longs.add(lv);
            } else if (insn instanceof MethodInsnNode mi && mi.owner.equals(nodeCls) && mi.name.equals("a")) {
                sawCall = true;
            } else if (sawCall && insn instanceof MethodInsnNode mi && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                if (longs.size() >= 3) {
                    int s = longs.size();
                    return new long[]{longs.get(s - 3), longs.get(s - 2), longs.get(s - 1)};
                }
            }
        }
        return null;
    }

    public static List<AbstractInsnNode> realInsns(InsnList list) {
        List<AbstractInsnNode> out = new ArrayList<>(list.size());
        for (AbstractInsnNode n : list) {
            if (n.getOpcode() >= 0) out.add(n);
        }
        return out;
    }

    private static final class LongStack {
        private final long[] vals = new long[32];
        private int sp = 0;

        void clear() { sp = 0; }
        void pushInt(int v) { vals[sp++] = v; }
        void pushLong(long v) { vals[sp++] = v; }
        long popLong() { return vals[--sp]; }

        boolean step(AbstractInsnNode insn) {
            int op = insn.getOpcode();
            Integer iv = getIntConst(insn);
            if (iv != null) { pushInt(iv); return true; }
            if (op == Opcodes.LCONST_0) { pushLong(0L); return true; }
            if (op == Opcodes.LCONST_1) { pushLong(1L); return true; }
            if (op == Opcodes.LDC && ((LdcInsnNode) insn).cst instanceof Long lv) { pushLong(lv); return true; }
            if (op == Opcodes.I2L) { vals[sp - 1] = (long) (int) vals[sp - 1]; return true; }
            if (op == Opcodes.LSHL) { int s = (int) vals[--sp]; vals[sp - 1] <<= s; return true; }
            if (op == Opcodes.LUSHR) { int s = (int) vals[--sp]; vals[sp - 1] >>>= s; return true; }
            if (op == Opcodes.LSHR) { int s = (int) vals[--sp]; vals[sp - 1] >>= s; return true; }
            if (op == Opcodes.LOR) { long b = vals[--sp]; vals[sp - 1] |= b; return true; }
            if (op == Opcodes.LAND) { long b = vals[--sp]; vals[sp - 1] &= b; return true; }
            if (op == Opcodes.LXOR) { long b = vals[--sp]; vals[sp - 1] ^= b; return true; }
            return false;
        }
    }
}
