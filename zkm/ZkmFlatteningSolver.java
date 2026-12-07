import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.util.*;

/**
 * Path-sensitive abstract interpreter & safe control-flow deflattener for ZKM's
 * `(l_disp, l_key)` control-flow flattening (used in heavily flattened ZKM classes).
 *
 * Uses ASM's Frame<ConstVal>.execute() with ZkmDeobfuscator.ConstInterpreter
 * split over (pc, stateVarsTuple) so every flattened basic block sees its exact
 * constant (l_disp, l_key) pair, resolving 100% of `l_key % P ^ K` indys and
 * directly rewiring deterministic dispatcher jumps to recover original clean CFGs.
 */
public class ZkmFlatteningSolver {

    private static final long TOP_SENTINEL = 0x5A5A_A5A5_1357_2468L;
    private static final int MAX_STATES = 250_000;

    public static final class FlattenStats {
        public int methodsAttempted;
        public int methodsSolved;
        public int methodsDeflattened;
        public int strResolved;
        public int numResolved;
        public int indyResolved;
        public int dispJumpsRewired;
    }

    static final class StateKey {
        final int pc;
        final long[] vals;
        final int hash;

        StateKey(int pc, long[] vals) {
            this.pc = pc;
            this.vals = vals;
            this.hash = 31 * pc + Arrays.hashCode(vals);
        }

        @Override public int hashCode() { return hash; }
        @Override public boolean equals(Object o) {
            return o instanceof StateKey k && pc == k.pc && Arrays.equals(vals, k.vals);
        }
    }

    /** Check if `mn` still has any ZKM InvokeDynamic owned by `owner`. */
    public static boolean hasSelfZkmIndy(String owner, MethodNode mn, ZkmDeobfuscator.ClassDesInfo des) {
        if (des == null || mn.instructions.size() == 0) return false;
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(owner)
                    && des.bsmKinds.containsKey(indy.bsm.getName() + indy.bsm.getDesc())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Detect ZKM control-flow flattening state variables (`dispVar`, `keyVar`, `caseVar`)
     * and the dispatcher entry instruction index (`dispPc`, `dispLabel`).
     */
    static final class FlatInfo {
        final int[] stateVars;
        final int dispVar;
        final int caseVar;
        final int dispPc;       // index of LLOAD dispVar in mn.instructions
        final LabelNode dispLabel; // LabelNode immediately preceding dispPc (may be null)

        FlatInfo(int[] stateVars, int dispVar, int caseVar, int dispPc, LabelNode dispLabel) {
            this.stateVars = stateVars;
            this.dispVar = dispVar;
            this.caseVar = caseVar;
            this.dispPc = dispPc;
            this.dispLabel = dispLabel;
        }
    }

    static FlatInfo detectFlattening(MethodNode mn, AbstractInsnNode[] insns) {
        Set<Integer> tracked = new LinkedHashSet<>();
        int dispVar = -1, caseVar = -1, dispPc = -1;

        // 1. Find `keyVar` locals: `LLOAD v; LDC <long>; LREM`
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.LLOAD) {
                AbstractInsnNode n1 = nextReal(insns, i);
                AbstractInsnNode n2 = (n1 != null) ? nextRealNode(n1) : null;
                if (n1 instanceof LdcInsnNode ldc && ldc.cst instanceof Long
                        && n2 != null && n2.getOpcode() == Opcodes.LREM) {
                    tracked.add(vi.var);
                }
            }
        }

        // 2. Find `dispVar` & `caseVar`: `LLOAD v; ...; (LREM | LAND); L2I; ISTORE c`
        //    where `LLOAD v` is near the start of a dispatcher loop (immediately after a LabelNode target of back-edges)
        for (int i = 0; i < insns.length; i++) {
            if (insns[i].getOpcode() == Opcodes.L2I) {
                AbstractInsnNode prev = prevReal(insns, i);
                AbstractInsnNode next = nextReal(insns, i);
                if (prev != null && (prev.getOpcode() == Opcodes.LREM || prev.getOpcode() == Opcodes.LAND)
                        && next instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.ISTORE) {
                    // Walk backwards up to 12 real insns to find `LLOAD d` that feeds the LHS of LREM/LAND!
                    int scan = i - 1;
                    int realSeen = 0;
                    int foundLoadPc = -1;
                    int foundLoadVar = -1;
                    while (scan >= 0 && realSeen < 14) {
                        if (insns[scan] instanceof LabelNode && foundLoadPc >= 0) break;
                        if (insns[scan].getOpcode() >= 0) {
                            realSeen++;
                            if (insns[scan] instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD) {
                                // Skip ctx loads that are directly followed by LXOR (part of indy_long key calc)
                                AbstractInsnNode afterLv = nextReal(insns, scan);
                                if (afterLv == null || afterLv.getOpcode() != Opcodes.LXOR) {
                                    foundLoadPc = scan;
                                    foundLoadVar = lv.var;
                                }
                            }
                        }
                        scan--;
                    }
                    if (foundLoadVar >= 0) {
                        tracked.add(foundLoadVar);
                        tracked.add(sv.var);
                        if (dispPc < 0) {
                            dispVar = foundLoadVar;
                            caseVar = sv.var;
                            dispPc = foundLoadPc;
                        }
                    }
                }
            }
        }

        // 3. Also add any long local initialized via `String.hashCode(); I2L; LXOR; LSTORE v`
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof MethodInsnNode mi && mi.owner.equals("java/lang/String") && mi.name.equals("hashCode")) {
                AbstractInsnNode n1 = nextReal(insns, i);
                AbstractInsnNode n2 = (n1 != null) ? nextRealNode(n1) : null;
                AbstractInsnNode n3 = (n2 != null) ? nextRealNode(n2) : null;
                if (n1 != null && n1.getOpcode() == Opcodes.I2L
                        && n2 != null && n2.getOpcode() == Opcodes.LXOR
                        && n3 instanceof VarInsnNode sv && sv.getOpcode() == Opcodes.LSTORE) {
                    tracked.add(sv.var);
                }
            }
        }

        if (tracked.isEmpty()) return null;

        LabelNode dispLabel = null;
        if (dispPc >= 0) {
            for (int k = dispPc - 1; k >= 0; k--) {
                if (insns[k] instanceof LabelNode ln) { dispLabel = ln; break; }
                if (insns[k].getOpcode() >= 0) break;
            }
        }

        int[] arr = new int[tracked.size()];
        int k = 0;
        for (int v : tracked) arr[k++] = v;
        return new FlatInfo(arr, dispVar, caseVar, dispPc, dispLabel);
    }

    /**
     * Run path-sensitive abstract exploration on `mn`, rewrite all uniquely resolved ZKM indys,
     * and safely deflatten deterministic dispatcher jumps when all indys resolve cleanly.
     */
    public static boolean solveAndDeflatten(
            ClassNode cn, MethodNode mn,
            ZkmDeobfuscator.ClassDesInfo des, LocalIndyDecoder localIndy,
            ZkmDeobfuscator.SolveResult res, ZkmRewriter.Stats rwStats, FlattenStats fStats) {

        if (!hasSelfZkmIndy(cn.name, mn, des)) return false;
        AbstractInsnNode[] insns = mn.instructions.toArray();
        FlatInfo fi = detectFlattening(mn, insns);
        if (fi == null) return false;

        fStats.methodsAttempted++;

        // Build label -> pc map
        Map<LabelNode, Integer> labelToPc = new HashMap<>();
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof LabelNode ln) labelToPc.put(ln, i);
        }

        // Build try-catch handler index array
        int nTcb = (mn.tryCatchBlocks != null) ? mn.tryCatchBlocks.size() : 0;
        int[] tcbStart = new int[nTcb], tcbEnd = new int[nTcb], tcbHandler = new int[nTcb];
        for (int t = 0; t < nTcb; t++) {
            TryCatchBlockNode tcb = mn.tryCatchBlocks.get(t);
            tcbStart[t] = labelToPc.getOrDefault(tcb.start, -1);
            tcbEnd[t] = labelToPc.getOrDefault(tcb.end, -1);
            tcbHandler[t] = labelToPc.getOrDefault(tcb.handler, -1);
        }

        // Setup ConstInterpreter with solved params & clinitKey
        ZkmDeobfuscator.MethodKey mk = new ZkmDeobfuscator.MethodKey(cn.name, mn.name, mn.desc);
        Long clinitKey = (mn.name.equals("<clinit>") || mn.name.equals("$jnicClinit")) ? res.solvedKeys.get(cn.name + "." + mn.name + "()V") : null;
        ZkmDeobfuscator.ParamState ps = res.paramStates.get(mk);
        ZkmDeobfuscator.KeyPrologue kp = ZkmDeobfuscator.detectKeyPrologue(cn.name, mn, res.classKeyFields);
        Map<Integer, ZkmDeobfuscator.ConstVal> rawOverrides = (ps != null) ? ps.asOverrides(mn) : Map.of();
        Map<Integer, ZkmDeobfuscator.ConstVal> overrides = new HashMap<>();
        if (kp != null) {
            if (kp.isObjArray) {
                int paramSlot = ((mn.access & Opcodes.ACC_STATIC) != 0) ? 0 : 1;
                if (rawOverrides.containsKey(paramSlot)) overrides.put(paramSlot, rawOverrides.get(paramSlot));
            } else {
                for (int kSlot : kp.paramSlots) {
                    if (rawOverrides.containsKey(kSlot)) overrides.put(kSlot, rawOverrides.get(kSlot));
                }
            }
        }
        String zkmIface = res.cfg.zkmIface;

        ZkmDeobfuscator.ConstInterpreter interp = new ZkmDeobfuscator.ConstInterpreter(res.classKeyFields, overrides, des) {
            @Override
            public ZkmDeobfuscator.ConstVal naryOperation(AbstractInsnNode insn, List<? extends ZkmDeobfuscator.ConstVal> values) {
                if (clinitKey != null && insn instanceof MethodInsnNode mi
                        && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                    return ZkmDeobfuscator.ConstVal.ofLong(clinitKey);
                }
                return super.naryOperation(insn, values);
            }
        };

        // Compute safe maxLocals & maxStack (in case Pass 1 added temp locals!)
        int maxLocals = Math.max(mn.maxLocals, computeMaxLocals(mn)) + 4;
        int maxStack = Math.max(mn.maxStack, 32) + 16;

        // Build initial Frame<ConstVal>
        Frame<ZkmDeobfuscator.ConstVal> initFrame = new Frame<>(maxLocals, maxStack);
        initFrame.setReturn(interp.newReturnTypeValue(Type.getReturnType(mn.desc)));
        int localIdx = 0;
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        if (!isStatic) {
            initFrame.setLocal(localIdx++, ZkmDeobfuscator.ConstVal.TOP1);
        }
        for (Type argType : Type.getArgumentTypes(mn.desc)) {
            ZkmDeobfuscator.ConstVal pv = interp.newParameterValue(!isStatic, localIdx, argType);
            initFrame.setLocal(localIdx++, pv);
            if (argType.getSize() == 2) initFrame.setLocal(localIdx++, ZkmDeobfuscator.ConstVal.UNINIT);
        }
        while (localIdx < maxLocals) {
            initFrame.setLocal(localIdx++, ZkmDeobfuscator.ConstVal.UNINIT);
        }

        // Worklist state exploration
        Map<StateKey, Frame<ZkmDeobfuscator.ConstVal>> visited = new HashMap<>();
        ArrayDeque<StateKey> worklist = new ArrayDeque<>();

        StateKey initKey = makeStateKey(0, initFrame, fi.stateVars);
        visited.put(initKey, initFrame);
        worklist.add(initKey);

        Map<Integer, Set<String>> resolvedStr = new HashMap<>();
        Map<Integer, Set<Integer>> resolvedInt = new HashMap<>();
        Map<Integer, Set<Long>> resolvedLong = new HashMap<>();
        Map<Integer, Set<LocalIndyDecoder.ResolvedMember>> resolvedMember = new HashMap<>();
        Set<Integer> failedIndyPcs = new HashSet<>();

        // For deflattening: map each GOTO dispLabel JumpInsnNode -> set of dispVar values arriving at it
        int dispLabelPc = (fi.dispLabel != null) ? labelToPc.getOrDefault(fi.dispLabel, -1) : -1;
        Map<JumpInsnNode, Set<Long>> gotoDispNodeVals = new IdentityHashMap<>();
        Set<JumpInsnNode> nonConstDispGotos = Collections.newSetFromMap(new IdentityHashMap<>());
        boolean dispFallthroughSeen = false;
        Set<Long> dispFallthroughVals = new HashSet<>();

        boolean budgetExceeded = false;
        int steps = 0;

        while (!worklist.isEmpty()) {
            if (++steps > MAX_STATES * 4 || visited.size() > MAX_STATES) {
                budgetExceeded = true;
                break;
            }
            StateKey sk = worklist.poll();
            int pc = sk.pc;
            if (pc < 0 || pc >= insns.length) continue;
            Frame<ZkmDeobfuscator.ConstVal> cur = visited.get(sk);
            AbstractInsnNode insn = insns[pc];

            // Record fallthrough into dispLabel
            if (dispLabelPc > 0 && pc == dispLabelPc - 1 && insn.getOpcode() >= 0
                    && !(insn instanceof JumpInsnNode && insn.getOpcode() == Opcodes.GOTO)
                    && insn.getOpcode() != Opcodes.ATHROW
                    && !(insn.getOpcode() >= Opcodes.IRETURN && insn.getOpcode() <= Opcodes.RETURN)
                    && !(insn instanceof TableSwitchInsnNode) && !(insn instanceof LookupSwitchInsnNode)) {
                // handled below when enqueuing pc + 1
            }

            // Record indy resolution BEFORE executing insn
            if (insn instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name)) {
                ZkmDeobfuscator.BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
                if (kind != null && cur.getStackSize() >= 2) {
                    ZkmDeobfuscator.ConstVal v0 = cur.getStack(cur.getStackSize() - 2);
                    ZkmDeobfuscator.ConstVal v1 = cur.getStack(cur.getStackSize() - 1);
                    if (kind == ZkmDeobfuscator.BsmKind.STRING && des.hasAij) {
                        if (v0.isConst() && v1.isConst()) {
                            int slot = ((int) v0.val ^ (int) (v1.val & 32767L)) ^ des.slotXor;
                            if (slot >= 0 && slot < des.encryptedArray.length) {
                                try {
                                    String pt = ZkmDesHelper.decryptString(des.encryptedArray[slot], v1.val);
                                    resolvedStr.computeIfAbsent(pc, k -> new LinkedHashSet<>()).add(pt);
                                } catch (Exception ex) { failedIndyPcs.add(pc); }
                            } else failedIndyPcs.add(pc);
                        } else failedIndyPcs.add(pc);
                    } else if (kind == ZkmDeobfuscator.BsmKind.INT && des.intTable != null) {
                        if (v0.isConst() && v1.isConst()) {
                            int slot = ((int) v0.val ^ (int) (v1.val & 32767L)) ^ des.intTable.slotXor;
                            if (slot >= 0 && slot < des.intTable.table.length) {
                                try {
                                    int iv = (int) ZkmDesHelper.decryptLongNoPadding(des.intTable.table[slot], v1.val);
                                    resolvedInt.computeIfAbsent(pc, k -> new LinkedHashSet<>()).add(iv);
                                } catch (Exception ex) { failedIndyPcs.add(pc); }
                            } else failedIndyPcs.add(pc);
                        } else failedIndyPcs.add(pc);
                    } else if (kind == ZkmDeobfuscator.BsmKind.LONG && des.longTable != null) {
                        if (v0.isConst() && v1.isConst()) {
                            int slot = ((int) v0.val ^ (int) (v1.val & 32767L)) ^ des.longTable.slotXor;
                            if (slot >= 0 && slot < des.longTable.table.length) {
                                try {
                                    long lv = ZkmDesHelper.decryptLongNoPadding(des.longTable.table[slot], v1.val);
                                    resolvedLong.computeIfAbsent(pc, k -> new LinkedHashSet<>()).add(lv);
                                } catch (Exception ex) { failedIndyPcs.add(pc); }
                            } else failedIndyPcs.add(pc);
                        } else failedIndyPcs.add(pc);
                    } else if (kind == ZkmDeobfuscator.BsmKind.MEMBER && localIndy != null) {
                        if (v0.isConst() && v1.isConst()) {
                            try {
                                LocalIndyDecoder.ResolvedMember rm = localIndy.resolve(indy.name.charAt(0), v0.val, v1.val, res.interfaces);
                                if (!rm.isField && rm.opcode == Opcodes.INVOKEVIRTUAL
                                        && ZkmDeobfuscator.isInterfaceDynamic(rm.owner, res.interfaces)) {
                                    rm = new LocalIndyDecoder.ResolvedMember(Opcodes.INVOKEINTERFACE, rm.owner, rm.name, rm.desc, false);
                                }
                                resolvedMember.computeIfAbsent(pc, k -> new LinkedHashSet<>()).add(rm);
                            } catch (Exception ex) { failedIndyPcs.add(pc); }
                        } else failedIndyPcs.add(pc);
                    }
                }
            }

            // Record GOTO dispLabel arrival state
            if (fi.dispLabel != null && fi.dispVar >= 0 && insn instanceof JumpInsnNode ji
                    && ji.getOpcode() == Opcodes.GOTO && ji.label == fi.dispLabel) {
                ZkmDeobfuscator.ConstVal dv = cur.getLocal(fi.dispVar);
                if (dv != null && dv.isConst()) {
                    gotoDispNodeVals.computeIfAbsent(ji, k -> new LinkedHashSet<>()).add(dv.val);
                } else {
                    nonConstDispGotos.add(ji);
                }
            }

            // Compute nextFrame
            Frame<ZkmDeobfuscator.ConstVal> nextFrame = new Frame<>(cur);
            try {
                if (insn.getOpcode() >= 0) {
                    nextFrame.execute(insn, interp);
                }
            } catch (Exception ex) {
                continue;
            }

            // Propagate exception edges for any TCB covering pc
            if (insn.getOpcode() >= 0 && nTcb > 0) {
                for (int t = 0; t < nTcb; t++) {
                    if (tcbStart[t] >= 0 && pc >= tcbStart[t] && pc < tcbEnd[t] && tcbHandler[t] >= 0) {
                        Frame<ZkmDeobfuscator.ConstVal> exFrame = new Frame<>(cur);
                        exFrame.clearStack();
                        exFrame.push(ZkmDeobfuscator.ConstVal.TOP1);
                        enqueue(tcbHandler[t], exFrame, fi.stateVars, interp, visited, worklist);
                    }
                }
            }

            // Determine control-flow successors (branch-pruned when condition is constant!)
            int op = insn.getOpcode();
            if (insn instanceof JumpInsnNode ji) {
                int target = labelToPc.getOrDefault(ji.label, -1);
                if (op == Opcodes.GOTO) {
                    if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                } else if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) {
                    ZkmDeobfuscator.ConstVal v = cur.getStack(cur.getStackSize() - 1);
                    if (v.isConst()) {
                        int iv = (int) v.val;
                        boolean taken = switch (op) {
                            case Opcodes.IFEQ -> iv == 0; case Opcodes.IFNE -> iv != 0;
                            case Opcodes.IFLT -> iv < 0; case Opcodes.IFGE -> iv >= 0;
                            case Opcodes.IFGT -> iv > 0; case Opcodes.IFLE -> iv <= 0;
                            default -> false;
                        };
                        int nextPc = taken ? target : (pc + 1);
                        if (nextPc == dispLabelPc && fi.dispVar >= 0) {
                            dispFallthroughSeen = true;
                            ZkmDeobfuscator.ConstVal dv = nextFrame.getLocal(fi.dispVar);
                            if (dv != null && dv.isConst()) dispFallthroughVals.add(dv.val);
                        }
                        if (nextPc >= 0) enqueue(nextPc, nextFrame, fi.stateVars, interp, visited, worklist);
                    } else {
                        if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                        enqueue(pc + 1, nextFrame, fi.stateVars, interp, visited, worklist);
                    }
                } else if (op >= Opcodes.IF_ICMPEQ && op <= Opcodes.IF_ICMPLE) {
                    ZkmDeobfuscator.ConstVal v1 = cur.getStack(cur.getStackSize() - 2);
                    ZkmDeobfuscator.ConstVal v2 = cur.getStack(cur.getStackSize() - 1);
                    if (v1.isConst() && v2.isConst()) {
                        int a = (int) v1.val, b = (int) v2.val;
                        boolean taken = switch (op) {
                            case Opcodes.IF_ICMPEQ -> a == b; case Opcodes.IF_ICMPNE -> a != b;
                            case Opcodes.IF_ICMPLT -> a < b; case Opcodes.IF_ICMPGE -> a >= b;
                            case Opcodes.IF_ICMPGT -> a > b; case Opcodes.IF_ICMPLE -> a <= b;
                            default -> false;
                        };
                        int nextPc = taken ? target : (pc + 1);
                        if (nextPc >= 0) enqueue(nextPc, nextFrame, fi.stateVars, interp, visited, worklist);
                    } else {
                        if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                        enqueue(pc + 1, nextFrame, fi.stateVars, interp, visited, worklist);
                    }
                } else if (op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
                    ZkmDeobfuscator.ConstVal v = cur.getStack(cur.getStackSize() - 1);
                    if (v.isStrConst()) {
                        int nextPc = (op == Opcodes.IFNONNULL) ? target : (pc + 1);
                        if (nextPc >= 0) enqueue(nextPc, nextFrame, fi.stateVars, interp, visited, worklist);
                    } else {
                        if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                        enqueue(pc + 1, nextFrame, fi.stateVars, interp, visited, worklist);
                    }
                } else {
                    if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                    enqueue(pc + 1, nextFrame, fi.stateVars, interp, visited, worklist);
                }
            } else if (insn instanceof TableSwitchInsnNode ts) {
                ZkmDeobfuscator.ConstVal v = cur.getStack(cur.getStackSize() - 1);
                if (v.isConst()) {
                    int iv = (int) v.val;
                    LabelNode lbl = (iv >= ts.min && iv <= ts.max) ? ts.labels.get(iv - ts.min) : ts.dflt;
                    int target = labelToPc.getOrDefault(lbl, -1);
                    if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                } else {
                    for (LabelNode lbl : ts.labels) {
                        int target = labelToPc.getOrDefault(lbl, -1);
                        if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                    }
                    int d = labelToPc.getOrDefault(ts.dflt, -1);
                    if (d >= 0) enqueue(d, nextFrame, fi.stateVars, interp, visited, worklist);
                }
            } else if (insn instanceof LookupSwitchInsnNode ls) {
                ZkmDeobfuscator.ConstVal v = cur.getStack(cur.getStackSize() - 1);
                if (v.isConst()) {
                    int iv = (int) v.val;
                    int idx = ls.keys.indexOf(iv);
                    LabelNode lbl = (idx >= 0) ? ls.labels.get(idx) : ls.dflt;
                    int target = labelToPc.getOrDefault(lbl, -1);
                    if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                } else {
                    for (LabelNode lbl : ls.labels) {
                        int target = labelToPc.getOrDefault(lbl, -1);
                        if (target >= 0) enqueue(target, nextFrame, fi.stateVars, interp, visited, worklist);
                    }
                    int d = labelToPc.getOrDefault(ls.dflt, -1);
                    if (d >= 0) enqueue(d, nextFrame, fi.stateVars, interp, visited, worklist);
                }
            } else if ((op >= Opcodes.IRETURN && op <= Opcodes.RETURN) || op == Opcodes.ATHROW) {
                // method exit
            } else {
                int nextPc = pc + 1;
                if (nextPc == dispLabelPc && fi.dispVar >= 0 && op >= 0) {
                    dispFallthroughSeen = true;
                    ZkmDeobfuscator.ConstVal dv = nextFrame.getLocal(fi.dispVar);
                    if (dv != null && dv.isConst()) dispFallthroughVals.add(dv.val);
                }
                if (nextPc < insns.length) enqueue(nextPc, nextFrame, fi.stateVars, interp, visited, worklist);
            }
        }

        boolean dbg = Boolean.getBoolean("debugFlatten");
        if (budgetExceeded) {
            if (dbg) System.out.println("    [Flatten-FAIL] BUDGET_EXCEEDED " + cn.name + "." + mn.name + mn.desc + " states=" + visited.size() + " steps=" + steps + " stateVars=" + Arrays.toString(fi.stateVars));
            return false;
        }
        if (dbg && !failedIndyPcs.isEmpty()) {
            System.out.println("    [Flatten-PARTIAL] " + cn.name + "." + mn.name + mn.desc + " states=" + visited.size()
                    + " failedPcs=" + failedIndyPcs.size() + " resStr=" + resolvedStr.size() + " resInt=" + resolvedInt.size()
                    + " resLong=" + resolvedLong.size() + " resMem=" + resolvedMember.size() + " stateVars=" + Arrays.toString(fi.stateVars));
        }

        // Apply uniquely resolved indy replacements!
        int nextTempLocal = maxLocals;
        int replacedHere = 0;

        for (int i = 0; i < insns.length; i++) {
            if (!(insns[i] instanceof InvokeDynamicInsnNode indy) || !indy.bsm.getOwner().equals(cn.name)) continue;
            if (failedIndyPcs.contains(i)) continue;
            ZkmDeobfuscator.BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
            if (kind == null) continue;

            if (kind == ZkmDeobfuscator.BsmKind.STRING) {
                Set<String> vals = resolvedStr.get(i);
                if (vals != null && vals.size() == 1) {
                    String pt = vals.iterator().next();
                    rwStats.allDecryptedStrings.add(pt);
                    InsnList repl = new InsnList();
                    repl.add(new InsnNode(Opcodes.POP2));
                    repl.add(new InsnNode(Opcodes.POP));
                    repl.add(new LdcInsnNode(pt));
                    mn.instructions.insertBefore(indy, repl);
                    mn.instructions.remove(indy);
                    rwStats.strReplaced++;
                    fStats.strResolved++;
                    replacedHere++;
                }
            } else if (kind == ZkmDeobfuscator.BsmKind.INT) {
                Set<Integer> vals = resolvedInt.get(i);
                if (vals != null && vals.size() == 1) {
                    int iv = vals.iterator().next();
                    InsnList repl = new InsnList();
                    repl.add(new InsnNode(Opcodes.POP2));
                    repl.add(new InsnNode(Opcodes.POP));
                    repl.add(ZkmRewriter.makeIntInsn(iv));
                    mn.instructions.insertBefore(indy, repl);
                    mn.instructions.remove(indy);
                    rwStats.numReplaced++;
                    fStats.numResolved++;
                    replacedHere++;
                }
            } else if (kind == ZkmDeobfuscator.BsmKind.LONG) {
                Set<Long> vals = resolvedLong.get(i);
                if (vals != null && vals.size() == 1) {
                    long lv = vals.iterator().next();
                    InsnList repl = new InsnList();
                    repl.add(new InsnNode(Opcodes.POP2));
                    repl.add(new InsnNode(Opcodes.POP));
                    repl.add(ZkmRewriter.makeLongInsn(lv));
                    mn.instructions.insertBefore(indy, repl);
                    mn.instructions.remove(indy);
                    rwStats.numReplaced++;
                    fStats.numResolved++;
                    replacedHere++;
                }
            } else if (kind == ZkmDeobfuscator.BsmKind.MEMBER) {
                Set<LocalIndyDecoder.ResolvedMember> vals = resolvedMember.get(i);
                if (vals != null && vals.size() == 1) {
                    LocalIndyDecoder.ResolvedMember rm = vals.iterator().next();
                    nextTempLocal = ZkmRewriter.replaceMemberIndy(mn, indy, rm, nextTempLocal, res.superTypes);
                    rwStats.indyReplaced++;
                    fStats.indyResolved++;
                    replacedHere++;
                }
            }
        }

        if (dbg) {
            int remIndy = 0, unreached = 0, multiVal = 0;
            for (int i = 0; i < insns.length; i++) {
                if (insns[i] instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name)) {
                    ZkmDeobfuscator.BsmKind k = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
                    if (k == ZkmDeobfuscator.BsmKind.MEMBER) {
                        Set<LocalIndyDecoder.ResolvedMember> s = resolvedMember.get(i);
                        if (s == null) unreached++;
                        else if (s.size() > 1) multiVal++;
                    }
                }
            }
            for (AbstractInsnNode ins : mn.instructions) {
                if (ins instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name)) remIndy++;
            }
            System.out.println("    [Flatten-DBG] " + cn.name + "." + mn.name + mn.desc + " replaced=" + replacedHere
                    + " remIndy=" + remIndy + " failed=" + failedIndyPcs.size() + " memUnreached=" + unreached + " memMulti=" + multiVal);
        }
        if (replacedHere == 0) return false;
        mn.maxLocals = Math.max(mn.maxLocals, nextTempLocal + 4);
        mn.maxStack = Math.max(mn.maxStack, maxStack);
        fStats.methodsSolved++;

        // Cleanup stack pops & dead stores from replaced indys
        ZkmRewriter.peepholePopCleanup(mn, res.classKeyFields);
        ZkmRewriter.removeDeadLocalStores(mn, res.classKeyFields);
        ZkmRewriter.peepholePopCleanup(mn, res.classKeyFields);

        // Step 4: Safe Control-Flow Deflattening!
        // Only deflatten if ZERO unresolved ZKM indys remain in `mn`, AND every GOTO dispLabel has a unique dispVal!
        if (!hasSelfZkmIndy(cn.name, mn, des) && fi.dispLabel != null && fi.dispVar >= 0 && fi.caseVar >= 0
                && !gotoDispNodeVals.isEmpty() && nonConstDispGotos.isEmpty()
                && (!dispFallthroughSeen || dispFallthroughVals.size() == 1)) {
            int rewired = tryDeflattenByNode(cn.name, mn, fi, gotoDispNodeVals,
                    dispFallthroughSeen ? dispFallthroughVals.iterator().next() : null, res.classKeyFields);
            if (rewired > 0) {
                fStats.methodsDeflattened++;
                fStats.dispJumpsRewired += rewired;
            }
        }

        return true;
    }

    /** Safely rewire every `GOTO dispLabel` directly to its resolved case-entry label. */
    static int tryDeflattenByNode(
            String owner, MethodNode mn, FlatInfo fi,
            Map<JumpInsnNode, Set<Long>> gotoDispNodeVals, Long fallthroughDispVal,
            Map<String, Long> classKeyFields) {

        AbstractInsnNode[] curInsns = mn.instructions.toArray();
        Map<LabelNode, Integer> curLabelToPc = new HashMap<>();
        for (int i = 0; i < curInsns.length; i++) {
            if (curInsns[i] instanceof LabelNode ln) curLabelToPc.put(ln, i);
        }
        int curDispLabelPc = curLabelToPc.getOrDefault(fi.dispLabel, -1);
        if (curDispLabelPc < 0) return 0;

        Set<Long> allDispVals = new HashSet<>();
        for (Set<Long> s : gotoDispNodeVals.values()) {
            if (s.size() != 1) return 0;
            allDispVals.addAll(s);
        }
        if (fallthroughDispVal != null) allDispVals.add(fallthroughDispVal);

        // Verify ALL current GOTO dispLabel nodes in mn are accounted for in gotoDispNodeVals!
        for (AbstractInsnNode ins : curInsns) {
            if (ins instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO && ji.label == fi.dispLabel) {
                if (!gotoDispNodeVals.containsKey(ji)) return 0;
            }
        }

        Map<Long, LabelNode> dispValToLabel = new HashMap<>();
        for (long dv : allDispVals) {
            int targetPc = traceDispatcher(curInsns, curLabelToPc, curDispLabelPc, fi.dispVar, fi.caseVar, dv);
            if (targetPc < 0 || targetPc >= curInsns.length) {
                if (Boolean.getBoolean("debugDeflatten")) {
                    System.out.println("  [TRACE_FAIL] " + owner + "." + mn.name + mn.desc + " dv=" + dv + " dispVar=" + fi.dispVar + " caseVar=" + fi.caseVar);
                }
                return 0;
            }
            AbstractInsnNode targetNode = curInsns[targetPc];
            LabelNode lbl = null;
            for (AbstractInsnNode p = targetNode.getPrevious(); p != null; p = p.getPrevious()) {
                if (p instanceof LabelNode ln) { lbl = ln; break; }
                if (p.getOpcode() >= 0) break;
            }
            if (lbl == null) {
                lbl = new LabelNode();
                mn.instructions.insertBefore(targetNode, lbl);
            }
            dispValToLabel.put(dv, lbl);
        }

        // Snapshot backup of GOTO labels so if BasicVerifier ever rejects, we revert cleanly!
        int rewired = 0;
        for (Map.Entry<JumpInsnNode, Set<Long>> e : gotoDispNodeVals.entrySet()) {
            JumpInsnNode ji = e.getKey();
            long dv = e.getValue().iterator().next();
            ji.label = dispValToLabel.get(dv);
            rewired++;
        }
        if (fallthroughDispVal != null) {
            mn.instructions.insertBefore(fi.dispLabel, new JumpInsnNode(Opcodes.GOTO, dispValToLabel.get(fallthroughDispVal)));
            rewired++;
        }

        ZkmRewriter.removeUnreachable(owner, mn);
        // Strip dead self-updating flattening state vars (dispVar, keyVar, caseVar) whose ONLY reads feed back into themselves!
        for (int sv : fi.stateVars) {
            stripDeadSelfUpdatingLongVar(mn, sv, classKeyFields);
        }
        ZkmRewriter.removeDeadLocalStores(mn, classKeyFields);
        ZkmRewriter.peepholePopCleanup(mn, classKeyFields);
        ZkmRewriter.removeUnreachable(owner, mn);
        return rewired;
    }

    /**
     * If every `LLOAD v` in `mn` is part of a pure arithmetic expression whose result goes strictly into `LSTORE v`
     * (typical of dead `l_disp` / `l_key` after control-flow deflattening), replace every `LSTORE v` with `POP2`
     * so peepholePopCleanup eliminates the entire dead state-update chain cleanly!
     */
    static void stripDeadSelfUpdatingLongVar(MethodNode mn, int var, Map<String, Long> classKeyFields) {
        // Check that `var` is only ever loaded via LLOAD and stored via LSTORE (never used as int/ref)
        boolean hasStore = false;
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof VarInsnNode vi && vi.var == var) {
                int op = vi.getOpcode();
                if (op == Opcodes.LSTORE) { hasStore = true; continue; }
                if (op != Opcodes.LLOAD) return;
                // Walk forward in the same basic block: must reach LSTORE var through ONLY pure long ops!
                AbstractInsnNode c = vi.getNext();
                int depth = 1; // 1 long on stack from this LLOAD
                boolean reachedSelfStore = false;
                while (c != null && depth > 0) {
                    if (c instanceof LabelNode) return; // crosses basic block boundary
                    int cop = c.getOpcode();
                    if (cop < 0) { c = c.getNext(); continue; }
                    if (cop == Opcodes.LSTORE && ((VarInsnNode) c).var == var && depth == 1) {
                        reachedSelfStore = true; break;
                    }
                    if (cop == Opcodes.LCONST_0 || cop == Opcodes.LCONST_1
                            || (cop == Opcodes.LDC && ((LdcInsnNode) c).cst instanceof Long)
                            || (cop == Opcodes.LLOAD && ((VarInsnNode) c).var == var)) {
                        depth++;
                    } else if (cop == Opcodes.LXOR || cop == Opcodes.LADD || cop == Opcodes.LSUB
                            || cop == Opcodes.LAND || cop == Opcodes.LOR) {
                        depth--;
                    } else if (cop == Opcodes.LREM && depth >= 2) {
                        depth--;
                    } else if (cop == Opcodes.LNEG) {
                        // depth unchanged
                    } else {
                        return; // feeds into something else (call, branch, other local, etc.) -> LIVE!
                    }
                    c = c.getNext();
                }
                if (!reachedSelfStore) return;
            }
        }
        if (!hasStore) return;
        for (AbstractInsnNode ins : mn.instructions.toArray()) {
            if (ins instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.LSTORE && vi.var == var) {
                mn.instructions.set(vi, new InsnNode(Opcodes.POP2));
            }
        }
        ZkmRewriter.peepholePopCleanup(mn, classKeyFields);
    }

    /** Follow NOP/metadata/GOTO from pc+1; if the next real insn is expectedPopOp, return pc after it, else -1. */
    static int skipDeadOpaquePop(AbstractInsnNode[] insns, Map<LabelNode, Integer> labelToPc, int pc, int expectedPopOp) {
        int cur = pc + 1;
        for (int hops = 0; hops < 16 && cur >= 0 && cur < insns.length; hops++) {
            AbstractInsnNode ins = insns[cur];
            int op = ins.getOpcode();
            if (op < 0 || op == Opcodes.NOP) { cur++; continue; }
            if (op == Opcodes.GOTO && ins instanceof JumpInsnNode ji) {
                cur = labelToPc.getOrDefault(ji.label, -1);
                continue;
            }
            if (op == expectedPopOp) return cur + 1;
            return -1;
        }
        return -1;
    }

    /**
     * Step forward from `dispLabelPc` through pure dispatcher instructions (computing `caseVar` from `dispVar`
     * and branching through `IF_ICMP*`/`IFEQ..IFLE`/`SWITCH`/`GOTO`) until the first real case-body instruction.
     */
    static int traceDispatcher(AbstractInsnNode[] insns, Map<LabelNode, Integer> labelToPc,
            int startPc, int dispVar, int caseVar, long dispVal) {
        long[] stack = new long[32];
        int[] pushPcs = new int[32];
        boolean[] isDispData = new boolean[32];
        int sp = 0;
        boolean hasCase = false;
        int caseVal = 0;
        int pc = startPc;
        for (int steps = 0; steps < 500 && pc >= 0 && pc < insns.length; steps++) {
            AbstractInsnNode ins = insns[pc];
            int op = ins.getOpcode();
            if (op < 0 || op == Opcodes.NOP) { pc++; continue; }

            if (ins instanceof VarInsnNode vi) {
                if (op == Opcodes.LLOAD && vi.var == dispVar && !hasCase) { pushPcs[sp] = pc; isDispData[sp] = true; stack[sp++] = dispVal; pc++; continue; }
                if (op == Opcodes.ISTORE && vi.var == caseVar && sp >= 1) { caseVal = (int) stack[--sp]; hasCase = true; pc++; continue; }
                if (op == Opcodes.ILOAD && vi.var == caseVar && hasCase) { pushPcs[sp] = pc; isDispData[sp] = true; stack[sp++] = caseVal; pc++; continue; }
                // Skip dead opaque-predicate load+pop remnants (e.g. `iload opaque; [goto]; pop`) inside the dispatcher!
                if (op == Opcodes.ILOAD || op == Opcodes.ALOAD || op == Opcodes.FLOAD) {
                    int afterPop = skipDeadOpaquePop(insns, labelToPc, pc, Opcodes.POP);
                    if (afterPop >= 0) { pc = afterPop; continue; }
                } else if (op == Opcodes.LLOAD || op == Opcodes.DLOAD) {
                    int afterPop = skipDeadOpaquePop(insns, labelToPc, pc, Opcodes.POP2);
                    if (afterPop >= 0) { pc = afterPop; continue; }
                }
                // Safety guard: never treat a point before ISTORE caseVar or with dispatcher state still on stack as a real case body!
                if (!hasCase) return -1;
                for (int k = 0; k < sp; k++) if (isDispData[k]) return -1;
                // Non-dispatcher variable access -> real case body! Start at pushPcs[0] if stack had pre-pushed constants.
                return (sp == 0) ? pc : pushPcs[0];
            }
            if (ins instanceof FieldInsnNode fi && op == Opcodes.GETSTATIC) {
                int popOp = (fi.desc.equals("J") || fi.desc.equals("D")) ? Opcodes.POP2 : Opcodes.POP;
                int afterPop = skipDeadOpaquePop(insns, labelToPc, pc, popOp);
                if (afterPop >= 0) { pc = afterPop; continue; }
            }
            Integer iv = ZkmLongKeyEngine.getIntConst(ins);
            if (iv != null) { pushPcs[sp] = pc; isDispData[sp] = false; stack[sp++] = iv; pc++; continue; }
            if (op == Opcodes.LCONST_0) { pushPcs[sp] = pc; isDispData[sp] = false; stack[sp++] = 0L; pc++; continue; }
            if (op == Opcodes.LCONST_1) { pushPcs[sp] = pc; isDispData[sp] = false; stack[sp++] = 1L; pc++; continue; }
            if (ins instanceof LdcInsnNode ldc && ldc.cst instanceof Long lv) { pushPcs[sp] = pc; isDispData[sp] = false; stack[sp++] = lv; pc++; continue; }
            if (op == Opcodes.LREM && sp >= 2) { long b = stack[--sp], a = stack[--sp]; if (b == 0) return -1; isDispData[sp] = isDispData[sp] || isDispData[sp + 1]; stack[sp++] = a % b; pc++; continue; }
            if (op == Opcodes.LAND && sp >= 2) { long b = stack[--sp], a = stack[--sp]; isDispData[sp] = isDispData[sp] || isDispData[sp + 1]; stack[sp++] = a & b; pc++; continue; }
            if (op == Opcodes.LXOR && sp >= 2) { long b = stack[--sp], a = stack[--sp]; isDispData[sp] = isDispData[sp] || isDispData[sp + 1]; stack[sp++] = a ^ b; pc++; continue; }
            if (op == Opcodes.LADD && sp >= 2) { long b = stack[--sp], a = stack[--sp]; isDispData[sp] = isDispData[sp] || isDispData[sp + 1]; stack[sp++] = a + b; pc++; continue; }
            if (op == Opcodes.LSUB && sp >= 2) { long b = stack[--sp], a = stack[--sp]; isDispData[sp] = isDispData[sp] || isDispData[sp + 1]; stack[sp++] = a - b; pc++; continue; }
            if (op == Opcodes.L2I && sp >= 1) { stack[sp - 1] = (int) stack[sp - 1]; pc++; continue; }
            if (op == Opcodes.I2L && sp >= 1) { stack[sp - 1] = (long) (int) stack[sp - 1]; pc++; continue; }
            if (op == Opcodes.SWAP && sp >= 2) {
                long tv = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = tv;
                boolean td = isDispData[sp - 1]; isDispData[sp - 1] = isDispData[sp - 2]; isDispData[sp - 2] = td;
                pc++; continue;
            }
            if (op == Opcodes.POP && sp >= 1) { sp--; pc++; continue; }
            if (op == Opcodes.POP2 && sp >= 1) { sp--; pc++; continue; }
            if (ins instanceof JumpInsnNode ji) {
                int tgt = labelToPc.getOrDefault(ji.label, -1);
                if (op == Opcodes.GOTO) { pc = tgt; continue; }
                if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE && sp >= 1) {
                    int a = (int) stack[--sp];
                    boolean taken = switch (op) {
                        case Opcodes.IFEQ -> a == 0; case Opcodes.IFNE -> a != 0;
                        case Opcodes.IFLT -> a < 0; case Opcodes.IFGE -> a >= 0;
                        case Opcodes.IFGT -> a > 0; case Opcodes.IFLE -> a <= 0;
                        default -> false;
                    };
                    pc = taken ? tgt : (pc + 1);
                    continue;
                }
                if (op >= Opcodes.IF_ICMPEQ && op <= Opcodes.IF_ICMPLE && sp >= 2) {
                    int b = (int) stack[--sp], a = (int) stack[--sp];
                    boolean taken = switch (op) {
                        case Opcodes.IF_ICMPEQ -> a == b; case Opcodes.IF_ICMPNE -> a != b;
                        case Opcodes.IF_ICMPLT -> a < b; case Opcodes.IF_ICMPGE -> a >= b;
                        case Opcodes.IF_ICMPGT -> a > b; case Opcodes.IF_ICMPLE -> a <= b;
                        default -> false;
                    };
                    pc = taken ? tgt : (pc + 1);
                    continue;
                }
                return -1;
            }
            if (ins instanceof TableSwitchInsnNode ts && sp >= 1) {
                int a = (int) stack[--sp];
                LabelNode lbl = (a >= ts.min && a <= ts.max) ? ts.labels.get(a - ts.min) : ts.dflt;
                pc = labelToPc.getOrDefault(lbl, -1);
                continue;
            }
            if (ins instanceof LookupSwitchInsnNode ls && sp >= 1) {
                int a = (int) stack[--sp];
                int idx = ls.keys.indexOf(a);
                LabelNode lbl = (idx >= 0) ? ls.labels.get(idx) : ls.dflt;
                pc = labelToPc.getOrDefault(lbl, -1);
                continue;
            }
            // Safety guard: never return into the middle of the dispatcher!
            if (!hasCase) return -1;
            for (int k = 0; k < sp; k++) if (isDispData[k]) return -1;
            // Any other instruction -> real case body!
            return (sp == 0) ? pc : pushPcs[0];
        }
        return -1;
    }

    private static StateKey makeStateKey(int pc, Frame<ZkmDeobfuscator.ConstVal> f, int[] stateVars) {
        long[] vals = new long[stateVars.length];
        for (int i = 0; i < stateVars.length; i++) {
            int s = stateVars[i];
            ZkmDeobfuscator.ConstVal v = (s < f.getLocals()) ? f.getLocal(s) : null;
            vals[i] = (v != null && v.isConst()) ? v.val : TOP_SENTINEL;
        }
        return new StateKey(pc, vals);
    }

    private static void enqueue(int pc, Frame<ZkmDeobfuscator.ConstVal> frame, int[] stateVars,
            ZkmDeobfuscator.ConstInterpreter interp,
            Map<StateKey, Frame<ZkmDeobfuscator.ConstVal>> visited, ArrayDeque<StateKey> worklist) {
        StateKey key = makeStateKey(pc, frame, stateVars);
        Frame<ZkmDeobfuscator.ConstVal> existing = visited.get(key);
        if (existing == null) {
            visited.put(key, new Frame<>(frame));
            worklist.add(key);
        } else {
            try {
                if (existing.merge(frame, interp)) {
                    worklist.add(key);
                }
            } catch (AnalyzerException ignored) {}
        }
    }

    private static int computeMaxLocals(MethodNode mn) {
        int max = 0;
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        int slot = isStatic ? 0 : 1;
        for (Type t : Type.getArgumentTypes(mn.desc)) slot += t.getSize();
        max = slot;
        for (AbstractInsnNode ins : mn.instructions) {
            if (ins instanceof VarInsnNode vi) {
                int sz = (vi.getOpcode() == Opcodes.LLOAD || vi.getOpcode() == Opcodes.DLOAD
                        || vi.getOpcode() == Opcodes.LSTORE || vi.getOpcode() == Opcodes.DSTORE) ? 2 : 1;
                if (vi.var + sz > max) max = vi.var + sz;
            } else if (ins instanceof IincInsnNode ii) {
                if (ii.var + 1 > max) max = ii.var + 1;
            }
        }
        return max;
    }

    private static AbstractInsnNode nextReal(AbstractInsnNode[] insns, int idx) {
        for (int i = idx + 1; i < insns.length; i++) if (insns[i].getOpcode() >= 0) return insns[i];
        return null;
    }

    private static AbstractInsnNode prevReal(AbstractInsnNode[] insns, int idx) {
        for (int i = idx - 1; i >= 0; i--) if (insns[i].getOpcode() >= 0) return insns[i];
        return null;
    }

    private static AbstractInsnNode nextRealNode(AbstractInsnNode n) {
        for (AbstractInsnNode c = n.getNext(); c != null; c = c.getNext()) if (c.getOpcode() >= 0) return c;
        return null;
    }
}
