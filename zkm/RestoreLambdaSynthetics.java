import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

/**
 * Restores ACC_SYNTHETIC on private LambdaMetafactory target methods (when they capture
 * extra arguments or are only called via LambdaMetafactory) and wraps capturing
 * H_NEWINVOKESPECIAL / capturing non-private handles in synthetic lambda bridges so
 * Vineflower decompiles 100% valid Java 8 lambdas instead of broken method references!
 */
public class RestoreLambdaSynthetics {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: RestoreLambdaSynthetics <in.jar> <out.jar> [topClassesCsv]");
            System.exit(1);
        }
        String inJar = args[0];
        String outJar = args[1];
        Set<String> filterTop = null;
        if (args.length > 2) {
            filterTop = new HashSet<>(Arrays.asList(args[2].split(",")));
        }

        int markedSyn = 0, wrappedCtors = 0, wrappedNonPriv = 0, classesChanged = 0;

        try (JarFile jf = new JarFile(inJar);
             JarOutputStream jos = new JarOutputStream(Files.newOutputStream(Paths.get(outJar)))) {
            Enumeration<JarEntry> en = jf.entries();
            while (en.hasMoreElements()) {
                JarEntry je = en.nextElement();
                if (je.isDirectory()) continue;
                byte[] bytes;
                try (InputStream is = jf.getInputStream(je)) { bytes = is.readAllBytes(); }
                if (!je.getName().endsWith(".class")) {
                    if (filterTop == null) {
                        jos.putNextEntry(new JarEntry(je.getName()));
                        jos.write(bytes);
                        jos.closeEntry();
                    }
                    continue;
                }
                String internal = je.getName().substring(0, je.getName().length() - 6);
                String top = internal.contains("$") ? internal.substring(0, internal.indexOf('$')) : internal;
                if (filterTop != null && !filterTop.contains(top)) continue;

                ClassNode cn = new ClassNode();
                new ClassReader(bytes).accept(cn, 0);

                // Map direct calls within this class (so we don't mark a directly-called method ACC_SYNTHETIC and hide it!)
                Set<String> directCalled = new HashSet<>();
                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode ins : mn.instructions) {
                        if (ins instanceof MethodInsnNode mi && mi.owner.equals(cn.name)) {
                            directCalled.add(mi.name + mi.desc);
                        }
                    }
                }

                Map<String, MethodNode> byKey = new HashMap<>();
                for (MethodNode mn : cn.methods) byKey.put(mn.name + mn.desc, mn);

                boolean changed = false;
                List<MethodNode> addedBridges = new ArrayList<>();
                int bridgeCounter = 0;

                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode ins : mn.instructions) {
                        if (!(ins instanceof InvokeDynamicInsnNode indy)) continue;
                        if (indy.bsm == null || !indy.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")) continue;
                        if (indy.bsmArgs == null || indy.bsmArgs.length < 3) continue;
                        if (!(indy.bsmArgs[0] instanceof Type samType)) continue;
                        if (!(indy.bsmArgs[1] instanceof Handle h)) continue;
                        if (!(indy.bsmArgs[2] instanceof Type instType)) continue;

                        Type[] capTypes = Type.getArgumentTypes(indy.desc);
                        int tag = h.getTag();
                        boolean didWrapOrSyn = false;

                        // Case 1: H_NEWINVOKESPECIAL capturing arguments (e.g. (char, short, int) -> new Foo(c, s, i, a, b))
                        if (tag == Opcodes.H_NEWINVOKESPECIAL && capTypes.length > 0) {
                            Type[] samArgs = samType.getArgumentTypes();
                            Type[] instArgs = instType.getArgumentTypes();
                            Type[] ctorArgs = Type.getArgumentTypes(h.getDesc());
                            if (capTypes.length + instArgs.length == ctorArgs.length && samArgs.length == instArgs.length) {
                                String bName = "lambda$ctor$" + (bridgeCounter++);
                                StringBuilder bDesc = new StringBuilder("(");
                                for (Type t : capTypes) bDesc.append(t.getDescriptor());
                                for (Type t : samArgs) bDesc.append(t.getDescriptor());
                                bDesc.append(")").append(instType.getReturnType().getDescriptor());
                                MethodNode bm = new MethodNode(
                                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                        bName, bDesc.toString(), null, null);
                                bm.instructions.add(new TypeInsnNode(Opcodes.NEW, h.getOwner()));
                                bm.instructions.add(new InsnNode(Opcodes.DUP));
                                int slot = 0;
                                for (int i = 0; i < capTypes.length; i++) {
                                    bm.instructions.add(new VarInsnNode(capTypes[i].getOpcode(Opcodes.ILOAD), slot));
                                    slot += capTypes[i].getSize();
                                }
                                for (int i = 0; i < samArgs.length; i++) {
                                    bm.instructions.add(new VarInsnNode(samArgs[i].getOpcode(Opcodes.ILOAD), slot));
                                    Type targetT = ctorArgs[capTypes.length + i];
                                    if (samArgs[i].getSort() == Type.OBJECT && targetT.getSort() == Type.OBJECT && !samArgs[i].equals(targetT)) {
                                        bm.instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, targetT.getInternalName()));
                                    }
                                    slot += samArgs[i].getSize();
                                }
                                bm.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, h.getOwner(), "<init>", h.getDesc(), false));
                                bm.instructions.add(new InsnNode(Opcodes.ARETURN));
                                bm.maxLocals = slot;
                                bm.maxStack = slot + 4;
                                addedBridges.add(bm);
                                indy.bsmArgs[1] = new Handle(Opcodes.H_INVOKESTATIC, cn.name, bName, bDesc.toString(),
                                        (cn.access & Opcodes.ACC_INTERFACE) != 0);
                                indy.bsmArgs[2] = Type.getMethodType(instType.getReturnType(), samArgs);
                                wrappedCtors++;
                                changed = true;
                                didWrapOrSyn = true;
                            }
                        } else if (h.getOwner().equals(cn.name)) {
                            // Case 2: Handle points to a method in THIS class
                            MethodNode target = byKey.get(h.getName() + h.getDesc());
                            if (target != null) {
                                boolean isStaticTarget = (target.access & Opcodes.ACC_STATIC) != 0;
                                boolean capturesExtra = isStaticTarget ? (capTypes.length > 0) : (capTypes.length > 1);
                                boolean isPriv = (target.access & Opcodes.ACC_PRIVATE) != 0;
                                boolean isDirectlyCalled = directCalled.contains(target.name + target.desc);
                                boolean isIface = (cn.access & Opcodes.ACC_INTERFACE) != 0;

                                // Check if target writes to any captured parameter slot (e.g. ZKM `var1 = a ^ var1;`)
                                int capSlotLimit = 0;
                                for (Type ct : capTypes) capSlotLimit += ct.getSize();
                                boolean writesCap = false;
                                if (capturesExtra) {
                                    for (AbstractInsnNode ti : target.instructions) {
                                        if (ti instanceof VarInsnNode vi) {
                                            int op = vi.getOpcode();
                                            if (op >= Opcodes.ISTORE && op <= Opcodes.ASTORE && vi.var < capSlotLimit) {
                                                writesCap = true;
                                                break;
                                            }
                                        } else if (ti instanceof IincInsnNode ii && ii.var < capSlotLimit) {
                                            writesCap = true;
                                            break;
                                        }
                                    }
                                }

                                if (isPriv && !isDirectlyCalled && !isIface && !writesCap && (capturesExtra || target.name.startsWith("m_"))) {
                                    // Restore ACC_SYNTHETIC so Vineflower inlines it as a real Java 8 lambda!
                                    if ((target.access & Opcodes.ACC_SYNTHETIC) == 0) {
                                        target.access |= Opcodes.ACC_SYNTHETIC;
                                        markedSyn++;
                                        changed = true;
                                    }
                                    didWrapOrSyn = true;
                                } else if (capturesExtra) {
                                    // Target is non-private or directly called or in interface, YET captures extra args!
                                    // Wrap in a private static synthetic bridge so Vineflower emits a clean lambda calling target!
                                    Type[] samArgs = samType.getArgumentTypes();
                                    Type[] instArgs = instType.getArgumentTypes();
                                    Type[] tgtArgs = Type.getArgumentTypes(h.getDesc());
                                    int expected = (isStaticTarget ? 0 : 1) + tgtArgs.length;
                                    if (capTypes.length + instArgs.length == expected && samArgs.length == instArgs.length) {
                                        String bName = "lambda$wrap$" + (bridgeCounter++);
                                        StringBuilder bDesc = new StringBuilder("(");
                                        for (Type t : capTypes) bDesc.append(t.getDescriptor());
                                        for (Type t : samArgs) bDesc.append(t.getDescriptor());
                                        bDesc.append(")").append(instType.getReturnType().getDescriptor());
                                        MethodNode bm = new MethodNode(
                                                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                                bName, bDesc.toString(), null, null);
                                        int slot = 0;
                                        for (Type t : capTypes) {
                                            bm.instructions.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), slot));
                                            slot += t.getSize();
                                        }
                                        int tgtArgOffset = isStaticTarget ? capTypes.length : (capTypes.length - 1);
                                        for (int i = 0; i < samArgs.length; i++) {
                                            bm.instructions.add(new VarInsnNode(samArgs[i].getOpcode(Opcodes.ILOAD), slot));
                                            Type expectedT = tgtArgs[tgtArgOffset + i];
                                            if (samArgs[i].getSort() == Type.OBJECT && expectedT.getSort() == Type.OBJECT
                                                    && !samArgs[i].equals(expectedT)) {
                                                bm.instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, expectedT.getInternalName()));
                                            }
                                            slot += samArgs[i].getSize();
                                        }
                                        int op = switch (tag) {
                                            case Opcodes.H_INVOKESTATIC -> Opcodes.INVOKESTATIC;
                                            case Opcodes.H_INVOKESPECIAL -> Opcodes.INVOKESPECIAL;
                                            case Opcodes.H_INVOKEINTERFACE -> Opcodes.INVOKEINTERFACE;
                                            default -> Opcodes.INVOKEVIRTUAL;
                                        };
                                        bm.instructions.add(new MethodInsnNode(op, h.getOwner(), h.getName(), h.getDesc(), h.isInterface()));
                                        Type retT = Type.getReturnType(h.getDesc());
                                        Type instRet = instType.getReturnType();
                                        if (instRet.getSort() == Type.VOID && retT.getSort() != Type.VOID) {
                                            bm.instructions.add(new InsnNode(retT.getSize() == 2 ? Opcodes.POP2 : Opcodes.POP));
                                            bm.instructions.add(new InsnNode(Opcodes.RETURN));
                                        } else {
                                            bm.instructions.add(new InsnNode(instRet.getOpcode(Opcodes.IRETURN)));
                                        }
                                        bm.maxLocals = slot;
                                        bm.maxStack = slot + 4;
                                        addedBridges.add(bm);
                                        indy.bsmArgs[1] = new Handle(Opcodes.H_INVOKESTATIC, cn.name, bName, bDesc.toString(), isIface);
                                        indy.bsmArgs[2] = Type.getMethodType(instType.getReturnType(), samArgs);
                                        wrappedNonPriv++;
                                        changed = true;
                                        didWrapOrSyn = true;
                                    }
                                }
                            }
                        } else if (capTypes.length > (tag == Opcodes.H_INVOKESTATIC ? 0 : 1)) {
                            // Cross-class capturing method handle (e.g. calling another class's static method with captured key!)
                            boolean isStaticTarget = (tag == Opcodes.H_INVOKESTATIC);
                            Type[] samArgs = samType.getArgumentTypes();
                            Type[] instArgs = instType.getArgumentTypes();
                            Type[] tgtArgs = Type.getArgumentTypes(h.getDesc());
                            int expected = (isStaticTarget ? 0 : 1) + tgtArgs.length;
                            boolean isIface = (cn.access & Opcodes.ACC_INTERFACE) != 0;
                            if (capTypes.length + instArgs.length == expected && samArgs.length == instArgs.length && !isIface) {
                                String bName = "lambda$xwrap$" + (bridgeCounter++);
                                StringBuilder bDesc = new StringBuilder("(");
                                for (Type t : capTypes) bDesc.append(t.getDescriptor());
                                for (Type t : samArgs) bDesc.append(t.getDescriptor());
                                bDesc.append(")").append(instType.getReturnType().getDescriptor());
                                MethodNode bm = new MethodNode(
                                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                                        bName, bDesc.toString(), null, null);
                                int slot = 0;
                                for (Type t : capTypes) {
                                    bm.instructions.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), slot));
                                    slot += t.getSize();
                                }
                                int tgtArgOffset = isStaticTarget ? capTypes.length : (capTypes.length - 1);
                                for (int i = 0; i < samArgs.length; i++) {
                                    bm.instructions.add(new VarInsnNode(samArgs[i].getOpcode(Opcodes.ILOAD), slot));
                                    Type expectedT = tgtArgs[tgtArgOffset + i];
                                    if (samArgs[i].getSort() == Type.OBJECT && expectedT.getSort() == Type.OBJECT
                                            && !samArgs[i].equals(expectedT)) {
                                        bm.instructions.add(new TypeInsnNode(Opcodes.CHECKCAST, expectedT.getInternalName()));
                                    }
                                    slot += samArgs[i].getSize();
                                }
                                int op = switch (tag) {
                                    case Opcodes.H_INVOKESTATIC -> Opcodes.INVOKESTATIC;
                                    case Opcodes.H_INVOKESPECIAL -> Opcodes.INVOKESPECIAL;
                                    case Opcodes.H_INVOKEINTERFACE -> Opcodes.INVOKEINTERFACE;
                                    default -> Opcodes.INVOKEVIRTUAL;
                                };
                                bm.instructions.add(new MethodInsnNode(op, h.getOwner(), h.getName(), h.getDesc(), h.isInterface()));
                                Type retT = Type.getReturnType(h.getDesc());
                                Type instRet = instType.getReturnType();
                                if (instRet.getSort() == Type.VOID && retT.getSort() != Type.VOID) {
                                    bm.instructions.add(new InsnNode(retT.getSize() == 2 ? Opcodes.POP2 : Opcodes.POP));
                                    bm.instructions.add(new InsnNode(Opcodes.RETURN));
                                } else {
                                    bm.instructions.add(new InsnNode(instRet.getOpcode(Opcodes.IRETURN)));
                                }
                                bm.maxLocals = slot;
                                bm.maxStack = slot + 4;
                                addedBridges.add(bm);
                                indy.bsmArgs[1] = new Handle(Opcodes.H_INVOKESTATIC, cn.name, bName, bDesc.toString(), false);
                                indy.bsmArgs[2] = Type.getMethodType(instType.getReturnType(), samArgs);
                                wrappedNonPriv++;
                                changed = true;
                                didWrapOrSyn = true;
                            }
                        }

                        // Spill all captured arguments into fresh local variables right before INVOKEDYNAMIC
                        // so Vineflower ALWAYS sees simple VarExprent operands (never GETFIELD / I2C / I2S)
                        // and substitutes 100% of synthetic lambda parameters instead of leaving undeclared var0/var1x!
                        boolean isSuperHandle = (tag == Opcodes.H_INVOKESPECIAL && !h.getOwner().equals(cn.name));
                        if (didWrapOrSyn && capTypes.length > 0 && !isSuperHandle) {
                            boolean skipSpill = (capTypes.length == 1
                                    && ins.getPrevious() instanceof VarInsnNode vi
                                    && vi.getOpcode() == Opcodes.ALOAD && vi.var == 0);
                            if (!skipSpill) {
                                int[] slots = new int[capTypes.length];
                                int nextLocal = Math.max(mn.maxLocals, 1);
                                for (int i = 0; i < capTypes.length; i++) {
                                    slots[i] = nextLocal;
                                    nextLocal += capTypes[i].getSize();
                                }
                                InsnList spill = new InsnList();
                                for (int i = capTypes.length - 1; i >= 0; i--) {
                                    spill.add(new VarInsnNode(capTypes[i].getOpcode(Opcodes.ISTORE), slots[i]));
                                }
                                for (int i = 0; i < capTypes.length; i++) {
                                    spill.add(new VarInsnNode(capTypes[i].getOpcode(Opcodes.ILOAD), slots[i]));
                                }
                                mn.instructions.insertBefore(indy, spill);
                                mn.maxLocals = nextLocal;
                                changed = true;
                            }
                        }
                    }
                }

                if (changed) {
                    cn.methods.addAll(addedBridges);
                    classesChanged++;
                    System.out.println("CHANGED_TOP:" + top);
                    ClassWriter cw = new ClassWriter(0);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                }
                jos.putNextEntry(new JarEntry(je.getName()));
                jos.write(bytes);
                jos.closeEntry();
            }
        }
        System.out.println("RestoreLambdaSynthetics DONE: classesChanged=" + classesChanged
                + " markedSyn=" + markedSyn + " wrappedCtors=" + wrappedCtors + " wrappedNonPriv=" + wrappedNonPriv);
    }
}
