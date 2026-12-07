import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.io.*;
import java.util.*;
import java.util.zip.*;

/**
 * Pure static ZKM bytecode rewriter for ZKM-obfuscated JARs.
 * Uses ZkmDeobfuscator's solved keys/constants/local-indys to emit clean,
 * BasicVerifier-verified deobfuscated classes (preserving JNIC-backed native classes intact).
 */
public class ZkmRewriter {

    /** Static ClassWriter that computes Java 8+ StackMapTable frames without loading target classes. */
    static class StaticClassWriter extends ClassWriter {
        private final Map<String, ClassNode> allClasses;
        private final Map<String, String> libSupers;
        private final Set<String> libInterfaces;
        private final Map<String, String> jdkSuperCache = new HashMap<>();
        private final Map<String, Boolean> jdkIfaceCache = new HashMap<>();

        StaticClassWriter(Map<String, ClassNode> allClasses, Map<String, String> libSupers, Set<String> libInterfaces) {
            super(ClassWriter.COMPUTE_FRAMES);
            this.allClasses = allClasses;
            this.libSupers = libSupers;
            this.libInterfaces = libInterfaces;
        }

        private String getSuper(String internal) {
            if ("java/lang/Object".equals(internal)) return null;
            ClassNode cn = allClasses.get(internal);
            if (cn != null) return cn.superName;
            if (libSupers.containsKey(internal)) return libSupers.get(internal);
            if (jdkSuperCache.containsKey(internal)) return jdkSuperCache.get(internal);
            loadJdkMeta(internal);
            return jdkSuperCache.getOrDefault(internal, "java/lang/Object");
        }

        private boolean isInterface(String internal) {
            ClassNode cn = allClasses.get(internal);
            if (cn != null) return (cn.access & Opcodes.ACC_INTERFACE) != 0;
            if (libInterfaces.contains(internal)) return true;
            if (libSupers.containsKey(internal)) return false;
            if (jdkIfaceCache.containsKey(internal)) return jdkIfaceCache.get(internal);
            loadJdkMeta(internal);
            return jdkIfaceCache.getOrDefault(internal, false);
        }

        private void loadJdkMeta(String internal) {
            try (InputStream is = ClassLoader.getSystemResourceAsStream(internal + ".class")) {
                if (is != null) {
                    ClassReader cr = new ClassReader(is.readAllBytes());
                    jdkSuperCache.put(internal, cr.getSuperName());
                    jdkIfaceCache.put(internal, (cr.getAccess() & Opcodes.ACC_INTERFACE) != 0);
                    return;
                }
            } catch (Exception ignored) {}
            jdkSuperCache.put(internal, "java/lang/Object");
            jdkIfaceCache.put(internal, false);
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            if (type1.equals(type2)) return type1;
            if (type1.equals("java/lang/Object") || type2.equals("java/lang/Object")) return "java/lang/Object";
            if (isInterface(type1) || isInterface(type2)) return "java/lang/Object";
            Set<String> anc1 = new HashSet<>();
            String c = type1;
            while (c != null) {
                anc1.add(c);
                c = getSuper(c);
            }
            c = type2;
            while (c != null) {
                if (anc1.contains(c)) return c;
                c = getSuper(c);
            }
            return "java/lang/Object";
        }
    }

    static class Stats {
        int classesWritten, classesPassthrough, classesJnicPreserved, classesFallbackMaxs, classesVerifyOk, classesVerifyErr;
        int strReplaced, strUnresolved, numReplaced, numUnresolved, indyReplaced, indyUnresolved;
        int opaqueJumpsPruned, fakeCatchesRemoved, fakeHelpersRemoved;
        int clinitDesCleaned, clinitDirectInlined, clinitNoPadCleaned, clinitLocalIndyCleaned;
        int zkmKeyFieldsRemoved, zkmHelpersRemoved, deadPrologueStoresRemoved;
        Set<String> allDecryptedStrings = new LinkedHashSet<>();
        List<String> unresolvedList = new ArrayList<>();
        List<String> verifyErrors = new ArrayList<>();
    }

    public static void main(String[] args) throws Exception {
        // Supports both:
        //   ZkmRewriter <inJar> <outJar> <outStrings> <outReport> [extraSitesTsv] [liveKeysTsv] [libsJar] [prefixesCsv]
        //   ZkmRewriter auto <inJar> <outJar> <outStrings> <outReport> [extraSitesTsv] [liveKeysTsv] [libsJar] [prefixesCsv]
        int off = 0;
        String mode = "auto";
        if (args.length >= 1 && args[0].equals("auto")) {
            off = 1;
        }
        if (args.length - off < 4) {
            System.err.println("Usage: ZkmRewriter [auto] <inJar> <outJar> <outStrings> <outReport> [extraSitesTsv|-] [liveKeysTsv|-] [libsJar|-] [prefixesCsv|-]");
            System.exit(1);
        }
        String inJar = args[off];
        String outJar = args[off + 1];
        String outStrings = args[off + 2];
        String outReport = args[off + 3];
        String extraSites = args.length > off + 4 && !args[off + 4].equals("-") ? args[off + 4] : null;
        String liveKeys = args.length > off + 5 && !args[off + 5].equals("-") ? args[off + 5] : null;
        String libsJar = args.length > off + 6 && !args[off + 6].equals("-") ? args[off + 6] : null;
        String prefixesCsv = args.length > off + 7 && !args[off + 7].equals("-") ? args[off + 7] : null;

        ZkmDeobfuscator.Config cfg = autoDetectConfig(inJar, extraSites, liveKeys, libsJar, prefixesCsv);

        long t0 = System.currentTimeMillis();
        ZkmDeobfuscator.SolveResult res = ZkmDeobfuscator.runAnalysis(inJar, cfg);
        System.out.println("Analysis done in " + (System.currentTimeMillis() - t0) + "ms. Loading lib hierarchy & starting rewrite...");

        // Index lib superclasses/interfaces for COMPUTE_FRAMES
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

        // Load raw original bytes from inJar for untouched passthrough / JNIC classes
        Map<String, byte[]> rawJarBytes = new LinkedHashMap<>();
        try (ZipFile zf = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (ze.isDirectory()) continue;
                rawJarBytes.put(ze.getName(), zf.getInputStream(ze).readAllBytes());
            }
        }

        Stats st = new Stats();
        Set<String> rewrittenNames = new HashSet<>();
        Map<String, Set<MethodNode>> classZkmHelpers = new HashMap<>();
        Map<String, Set<MethodNode>> classFakeHelpers = new HashMap<>();

        // PASS 1: Rewrite all non-flattened resolved indys, prune constant LCMP/keyParam jumps, strip fake catches
        for (ClassNode cn : res.obfClasses) {
            rewriteClassPass1(cn, res, st, classZkmHelpers, classFakeHelpers);
            rewrittenNames.add(cn.name);
        }

        // PASS 2: In-memory ZkmFlowCleaner (folds ALL class-level opaque predicates, including hybrid JNIC classes' pure-Java methods!)
        Set<String> flowSkip = new HashSet<>(cfg.zkmRuntime);
        // Only run flow cleaner on target rewritten classes (skip passthrough third-party libs)
        for (String name : res.allClasses.keySet()) {
            if (!rewrittenNames.contains(name)) flowSkip.add(name);
        }
        ZkmFlowCleaner.foldOpaquePredicatesInMemory(res.allClasses, flowSkip);

        // PASS 3: Path-sensitive ZkmFlatteningSolver + safe CFG deflattening on all methods with remaining ZKM indys!
        ZkmFlatteningSolver.FlattenStats fStats = new ZkmFlatteningSolver.FlattenStats();
        for (ClassNode cn : res.obfClasses) {
            ZkmDeobfuscator.ClassDesInfo des = res.desInfos.get(cn.name);
            LocalIndyDecoder localIndy = res.indyDecoders.get(cn.name);
            if (des == null) continue;
            Set<MethodNode> zh = classZkmHelpers.getOrDefault(cn.name, Set.of());
            Set<MethodNode> fh = classFakeHelpers.getOrDefault(cn.name, Set.of());
            for (MethodNode mn : cn.methods) {
                if (zh.contains(mn) || fh.contains(mn) || mn.instructions.size() == 0) continue;
                ZkmFlatteningSolver.solveAndDeflatten(cn, mn, des, localIndy, res, st, fStats);
            }
        }
        System.out.printf("  [Flatten] attempted=%d, solved=%d, deflattened=%d (jumpsRewired=%d) | +STR=%d, +NUM=%d, +INDY=%d%n",
                fStats.methodsAttempted, fStats.methodsSolved, fStats.methodsDeflattened, fStats.dispJumpsRewired,
                fStats.strResolved, fStats.numResolved, fStats.indyResolved);

        // PASS 3B: Post-flatten re-propagation & re-solve (handles call chains revealed by Pass 3 deflattening, e.g. 49Si->49hH/49Dp!)
        Map<ZkmDeobfuscator.MethodKey, MethodNode> reMethodMap = new LinkedHashMap<>();
        for (ClassNode cn : res.obfClasses) {
            for (MethodNode mn : cn.methods) reMethodMap.put(new ZkmDeobfuscator.MethodKey(cn.name, mn.name, mn.desc), mn);
        }
        Map<ZkmDeobfuscator.MethodKey, Set<ZkmDeobfuscator.MethodKey>> reHier =
                ZkmDeobfuscator.buildHierarchyFamilies(reMethodMap, res.subTypes, res.superTypes);
        for (int round = 1; round <= 6; round++) {
            int beforeSolved = fStats.methodsSolved + st.strReplaced + st.numReplaced + st.indyReplaced;
            ZkmDeobfuscator.runForwardPropagation(reMethodMap, reHier, res.subTypes, res.superTypes,
                    res.classKeyFields, res.solvedKeys, res.desInfos, res.indyDecoders, res.interfaces,
                    res.paramStates, cfg.zkmIface, reMethodMap.keySet());
            for (ClassNode cn : res.obfClasses) {
                ZkmDeobfuscator.ClassDesInfo des = res.desInfos.get(cn.name);
                LocalIndyDecoder localIndy = res.indyDecoders.get(cn.name);
                if (des == null) continue;
                Set<MethodNode> zh = classZkmHelpers.getOrDefault(cn.name, Set.of());
                Set<MethodNode> fh = classFakeHelpers.getOrDefault(cn.name, Set.of());
                Set<String> fk = new HashSet<>();
                for (MethodNode f : fh) fk.add(f.name + f.desc);
                for (MethodNode mn : cn.methods) {
                    if (zh.contains(mn) || fh.contains(mn) || mn.instructions.size() == 0) continue;
                    if (!ZkmFlatteningSolver.hasSelfZkmIndy(cn.name, mn, des)) continue;
                    rewriteMethod(cn, mn, des, localIndy, fk, res, st);
                }
            }
            ZkmFlowCleaner.foldOpaquePredicatesInMemory(res.allClasses, flowSkip);
            for (ClassNode cn : res.obfClasses) {
                ZkmDeobfuscator.ClassDesInfo des = res.desInfos.get(cn.name);
                LocalIndyDecoder localIndy = res.indyDecoders.get(cn.name);
                if (des == null) continue;
                Set<MethodNode> zh = classZkmHelpers.getOrDefault(cn.name, Set.of());
                Set<MethodNode> fh = classFakeHelpers.getOrDefault(cn.name, Set.of());
                for (MethodNode mn : cn.methods) {
                    if (zh.contains(mn) || fh.contains(mn) || mn.instructions.size() == 0) continue;
                    if (!ZkmFlatteningSolver.hasSelfZkmIndy(cn.name, mn, des)) continue;
                    ZkmFlatteningSolver.solveAndDeflatten(cn, mn, des, localIndy, res, st, fStats);
                }
            }
            int afterSolved = fStats.methodsSolved + st.strReplaced + st.numReplaced + st.indyReplaced;
            System.out.printf("  [Pass 3B round %d] delta=%d (total flatten solved=%d, +STR=%d, +NUM=%d, +INDY=%d)%n",
                    round, afterSolved - beforeSolved, fStats.methodsSolved, fStats.strResolved, fStats.numResolved, fStats.indyResolved);
            if (afterSolved == beforeSolved) break;
        }

        // PASS 4: Replace any remaining truly-unresolvable indys with stack-safe markers, clean <clinit> & ZKM helpers/fields!
        for (ClassNode cn : res.obfClasses) {
            finalizeClassPass4(cn, res, st,
                    classZkmHelpers.getOrDefault(cn.name, new HashSet<>()),
                    classFakeHelpers.getOrDefault(cn.name, new HashSet<>()));
        }

        // Finalize visibility / bridges / enum InnerClasses / StringConcatFactory / generic signatures / LVTs for Vineflower
        ZkmFlowCleaner.finalizeForDecompile(res.allClasses, flowSkip);

        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outJar))) {
            for (Map.Entry<String, byte[]> entry : rawJarBytes.entrySet()) {
                String entryName = entry.getKey();
                if (!entryName.endsWith(".class")) {
                    zos.putNextEntry(new ZipEntry(entryName));
                    zos.write(entry.getValue());
                    zos.closeEntry();
                    continue;
                }
                String internalName = entryName.substring(0, entryName.length() - 6);
                if (cfg.zkmRuntime.contains(internalName)) continue; // strip ZKM LongKey runtime

                if (res.jnicClasses.contains(internalName)) {
                    st.classesJnicPreserved++;
                }
                if (!rewrittenNames.contains(internalName)) {
                    zos.putNextEntry(new ZipEntry(entryName));
                    zos.write(entry.getValue());
                    zos.closeEntry();
                    st.classesPassthrough++;
                    continue;
                }

                ClassNode cn = res.allClasses.get(internalName);
                byte[] bytes;
                try {
                    sanitizeMethodMeta(cn);
                    StaticClassWriter cw = new StaticClassWriter(res.allClasses, libSupers, libInterfaces);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                } catch (Throwable t) {
                    st.classesFallbackMaxs++;
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                    cn.accept(cw);
                    bytes = cw.toByteArray();
                }

                try {
                    ClassNode checkCn = new ClassNode();
                    new ClassReader(bytes).accept(checkCn, 0);
                    for (MethodNode m : checkCn.methods) {
                        if (m.instructions.size() == 0) continue;
                        new Analyzer<>(new BasicVerifier()).analyze(checkCn.name, m);
                    }
                    st.classesVerifyOk++;
                } catch (Throwable vt) {
                    st.classesVerifyErr++;
                    if (st.verifyErrors.size() < 50) {
                        st.verifyErrors.add(cn.name + ": " + vt.getClass().getSimpleName() + ": " + vt.getMessage());
                    }
                }

                zos.putNextEntry(new ZipEntry(entryName));
                zos.write(bytes);
                zos.closeEntry();
                st.classesWritten++;
            }
        }

        // PASS 5: Safe zero-bloat CFG polish (OpenVapeCN ControlFlowDeobfuscator in best-effort per-class mode)
        // Cleans ZKM residual guards, opposite jumps on JNIC-hybrid opaque getters, identity rethrows & constant islands.
        // Disable with -DnoCfd=true if raw Pass 4 output is ever wanted.
        if (!Boolean.getBoolean("noCfd")) {
            java.nio.file.Path cfdReport = java.nio.file.Paths.get(outReport + ".cfd.tsv");
            cn.openvape.flowdeobf.ControlFlowDeobfuscator.Summary cfd =
                    cn.openvape.flowdeobf.ControlFlowDeobfuscator.polishSafeInPlace(
                            java.nio.file.Paths.get(outJar), cfdReport, rewrittenNames);
            System.out.printf("  [Pass 5 SafeCFD] changed=%d/%d classes, rounds=%d, perClassSkipped=%d (report=%s)%n",
                    cfd.changed, rewrittenNames.size(), cfd.rounds, cfd.failures, cfdReport);
        }

        // Write decrypted strings manifest
        try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(outStrings), "UTF-8"))) {
            for (String s : st.allDecryptedStrings) pw.println(escapeStr(s));
        }

        // Write summary report
        try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(outReport), "UTF-8"))) {
            pw.println("ZKM (" + mode + ") Rewrite completed in " + (System.currentTimeMillis() - t0) + "ms");
            pw.println("Classes rewritten=" + st.classesWritten + ", jnicPreserved=" + st.classesJnicPreserved
                    + ", passthrough=" + st.classesPassthrough + ", fallbackMaxs=" + st.classesFallbackMaxs);
            pw.println("Static BasicVerifier: ok=" + st.classesVerifyOk + ", err=" + st.classesVerifyErr);
            pw.println("Strings replaced: " + st.strReplaced + " (unresolved=" + st.strUnresolved + ", uniqueDecrypted=" + st.allDecryptedStrings.size() + ")");
            pw.println("Nums replaced:    " + st.numReplaced + " (unresolved=" + st.numUnresolved + ")");
            pw.println("Indys replaced:   " + st.indyReplaced + " (unresolved=" + st.indyUnresolved + ")");
            pw.println("Opaque jumps pruned: " + st.opaqueJumpsPruned);
            pw.println("Fake catches removed: " + st.fakeCatchesRemoved + " (fake helpers removed=" + st.fakeHelpersRemoved + ")");
            pw.println("Clinit cleaned: DES=" + st.clinitDesCleaned + " (directInlined=" + st.clinitDirectInlined
                    + "), NoPad=" + st.clinitNoPadCleaned + ", LocalIndy=" + st.clinitLocalIndyCleaned);
            pw.println("ZKM key fields removed: " + st.zkmKeyFieldsRemoved + ", ZKM helpers removed: " + st.zkmHelpersRemoved);
            pw.println("Dead prologue stores removed: " + st.deadPrologueStoresRemoved);
            if (!st.verifyErrors.isEmpty()) {
                pw.println("\nVerify errors (" + st.verifyErrors.size() + "):");
                st.verifyErrors.forEach(e -> pw.println("  " + e));
            }
            if (!st.unresolvedList.isEmpty()) {
                pw.println("\nRemaining unresolved sites (" + st.unresolvedList.size() + "):");
                st.unresolvedList.forEach(e -> pw.println("  " + e));
            }
        }

        System.out.println("=== ZKM (" + mode + ") REWRITE SUMMARY (" + (System.currentTimeMillis() - t0) + "ms) ===");
        System.out.printf("  Classes: rewritten=%d, jnic=%d, passthrough=%d, verifyOk=%d, verifyErr=%d, fallbackMaxs=%d%n",
                st.classesWritten, st.classesJnicPreserved, st.classesPassthrough, st.classesVerifyOk, st.classesVerifyErr, st.classesFallbackMaxs);
        System.out.printf("  STR: %d replaced (%d unres) | NUM: %d replaced (%d unres) | INDY: %d replaced (%d unres)%n",
                st.strReplaced, st.strUnresolved, st.numReplaced, st.numUnresolved, st.indyReplaced, st.indyUnresolved);
        System.out.printf("  Cleaned: opaqueJumps=%d, fakeCatches=%d, fakeHelpers=%d, clinitDes=%d(direct=%d), noPad=%d, localIndy=%d, keyFields=%d, zkmHelpers=%d%n",
                st.opaqueJumpsPruned, st.fakeCatchesRemoved, st.fakeHelpersRemoved,
                st.clinitDesCleaned, st.clinitDirectInlined, st.clinitNoPadCleaned, st.clinitLocalIndyCleaned,
                st.zkmKeyFieldsRemoved, st.zkmHelpersRemoved);
    }

    static ZkmDeobfuscator.Config autoDetectConfig(String inJar, String extraSites, String liveKeys, String libsJar, String prefixesCsv) throws Exception {
        Map<String, ClassNode> classes = new LinkedHashMap<>();
        try (ZipFile zf = new ZipFile(inJar)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                classes.put(cn.name, cn);
            }
        }
        String zkmNode = null, zkmIface = null, zkmTable = null;
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.startsWith("(JJLjava/lang/Object;)L") && m.desc.endsWith(";")) {
                    String retIface = m.desc.substring("(JJLjava/lang/Object;)L".length(), m.desc.length() - 1);
                    ClassNode itf = classes.get(retIface);
                    if (itf != null && (itf.access & Opcodes.ACC_INTERFACE) != 0) {
                        zkmNode = cn.name;
                        zkmIface = retIface;
                        break;
                    }
                }
            }
            if (zkmNode != null) break;
        }
        if (zkmNode != null && zkmIface != null) {
            ClassNode nodeCls = classes.get(zkmNode);
            for (MethodNode m : nodeCls.methods) {
                if ((m.access & Opcodes.ACC_STATIC) != 0 && m.desc.startsWith("(L") && m.desc.endsWith(";)V")) {
                    String cand = m.desc.substring(2, m.desc.length() - 3);
                    ClassNode tcn = classes.get(cand);
                    if (tcn != null && tcn.interfaces != null && tcn.interfaces.contains(zkmIface)) {
                        zkmTable = cand;
                        break;
                    }
                }
            }
            if (zkmTable == null) {
                for (ClassNode cn : classes.values()) {
                    if (!cn.name.equals(zkmNode) && cn.interfaces != null && cn.interfaces.contains(zkmIface)) {
                        zkmTable = cn.name;
                        break;
                    }
                }
            }
        }

        List<String> prefixes = new ArrayList<>();
        Set<String> exact = new LinkedHashSet<>();
        if (prefixesCsv != null && !prefixesCsv.isEmpty()) {
            for (String p : prefixesCsv.split(",")) {
                p = p.trim();
                if (!p.isEmpty()) prefixes.add(p);
            }
        } else {
            if (zkmNode != null) {
                int slash = zkmNode.indexOf('/');
                if (slash > 0) prefixes.add(zkmNode.substring(0, slash + 1));
            }
            for (ClassNode cn : classes.values()) {
                if (cn.name.equals(zkmNode) || cn.name.equals(zkmTable) || cn.name.equals(zkmIface)) continue;
                boolean matchesPrefix = false;
                for (String p : prefixes) if (cn.name.startsWith(p)) { matchesPrefix = true; break; }
                if (matchesPrefix) continue;
                for (MethodNode m : cn.methods) {
                    if ((zkmNode != null && ZkmLongKeyEngine.findLongKeyCall(m, zkmNode) != null)
                            || ZkmDeobfuscator.containsLdc(m, "DES/CBC/PKCS5Padding")
                            || ZkmDeobfuscator.containsLdc(m, "DES/CBC/NoPadding")) {
                        exact.add(cn.name);
                        break;
                    }
                }
            }
        }
        System.out.printf("Auto-detected ZKM runtime: node=%s, table=%s, iface=%s | targetPrefixes=%s, extraExact=%d%n",
                zkmNode, zkmTable, zkmIface, prefixes, exact.size());
        return new ZkmDeobfuscator.Config(zkmNode, zkmTable, zkmIface, prefixes, exact, extraSites, liveKeys, libsJar);
    }

    static void rewriteClassPass1(ClassNode cn, ZkmDeobfuscator.SolveResult res, Stats st,
            Map<String, Set<MethodNode>> classZkmHelpers, Map<String, Set<MethodNode>> classFakeHelpers) {
        ZkmDeobfuscator.ClassDesInfo des = res.desInfos.get(cn.name);
        LocalIndyDecoder localIndy = res.indyDecoders.get(cn.name);

        // 1. Identify all ZKM helper methods & fake catch helpers in `cn`
        Set<MethodNode> zkmHelpers = new HashSet<>();
        Set<String> fakeCatchHelperKeys = new HashSet<>();
        Set<MethodNode> fakeCatchHelpers = new HashSet<>();
        for (MethodNode m : cn.methods) {
            if (isZkmHelper(cn.name, m, des, localIndy)) zkmHelpers.add(m);
            if (isFakeCatchHelper(m)) {
                fakeCatchHelpers.add(m);
                fakeCatchHelperKeys.add(m.name + m.desc);
            }
        }
        classZkmHelpers.put(cn.name, zkmHelpers);
        classFakeHelpers.put(cn.name, fakeCatchHelpers);

        // 2. Rewrite every non-helper method in `cn` (defer unresolved placeholders until Pass 4!)
        for (MethodNode mn : cn.methods) {
            if (zkmHelpers.contains(mn) || fakeCatchHelpers.contains(mn) || mn.instructions.size() == 0) continue;
            rewriteMethod(cn, mn, des, localIndy, fakeCatchHelperKeys, res, st);
        }
    }

    static void finalizeClassPass4(ClassNode cn, ZkmDeobfuscator.SolveResult res, Stats st,
            Set<MethodNode> zkmHelpers, Set<MethodNode> fakeCatchHelpers) {
        ZkmDeobfuscator.ClassDesInfo des = res.desInfos.get(cn.name);
        LocalIndyDecoder localIndy = res.indyDecoders.get(cn.name);

        // 1. Replace any remaining truly-unresolved ZKM indys in non-helper methods with stack-safe markers
        if (des != null) {
            for (MethodNode mn : cn.methods) {
                if (zkmHelpers.contains(mn) || fakeCatchHelpers.contains(mn) || mn.instructions.size() == 0) continue;
                boolean replacedAny = false;
                ZkmDeobfuscator.MethodKey mk = new ZkmDeobfuscator.MethodKey(cn.name, mn.name, mn.desc);
                for (AbstractInsnNode ins : mn.instructions.toArray()) {
                    if (!(ins instanceof InvokeDynamicInsnNode indy) || !indy.bsm.getOwner().equals(cn.name)) continue;
                    ZkmDeobfuscator.BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
                    if (kind == null) continue;

                    if (kind == ZkmDeobfuscator.BsmKind.STRING) {
                        st.strUnresolved++;
                        if (st.unresolvedList.size() < 5000 && !st.unresolvedList.contains("STR " + mk)) st.unresolvedList.add("STR " + mk);
                        InsnList repl = new InsnList();
                        repl.add(new InsnNode(Opcodes.POP2));
                        repl.add(new InsnNode(Opcodes.POP));
                        repl.add(new LdcInsnNode("<UNRESOLVED_ZKM_STRING:" + cn.name + "." + mn.name + ">"));
                        mn.instructions.insertBefore(indy, repl);
                        mn.instructions.remove(indy);
                        replacedAny = true;
                    } else if (kind == ZkmDeobfuscator.BsmKind.INT || kind == ZkmDeobfuscator.BsmKind.LONG) {
                        boolean isLong = (kind == ZkmDeobfuscator.BsmKind.LONG);
                        st.numUnresolved++;
                        String uTag = (isLong ? "LONG " : "INT ") + mk;
                        if (st.unresolvedList.size() < 5000 && !st.unresolvedList.contains(uTag)) st.unresolvedList.add(uTag);
                        InsnList repl = new InsnList();
                        repl.add(new InsnNode(Opcodes.POP2));
                        repl.add(new InsnNode(Opcodes.POP));
                        repl.add(new InsnNode(isLong ? Opcodes.LCONST_0 : Opcodes.ICONST_0));
                        mn.instructions.insertBefore(indy, repl);
                        mn.instructions.remove(indy);
                        replacedAny = true;
                    } else if (kind == ZkmDeobfuscator.BsmKind.MEMBER) {
                        st.indyUnresolved++;
                        String uTag = "INDY " + mk + " " + indy.desc;
                        if (st.unresolvedList.size() < 5000 && !st.unresolvedList.contains(uTag)) st.unresolvedList.add(uTag);
                        InsnList repl = new InsnList();
                        Type[] iArgs = Type.getArgumentTypes(indy.desc);
                        for (int a = iArgs.length - 1; a >= 0; a--) {
                            repl.add(new InsnNode(iArgs[a].getSize() == 2 ? Opcodes.POP2 : Opcodes.POP));
                        }
                        Type iRet = Type.getReturnType(indy.desc);
                        switch (iRet.getSort()) {
                            case Type.VOID -> {}
                            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> repl.add(new InsnNode(Opcodes.ICONST_0));
                            case Type.LONG -> repl.add(new InsnNode(Opcodes.LCONST_0));
                            case Type.FLOAT -> repl.add(new InsnNode(Opcodes.FCONST_0));
                            case Type.DOUBLE -> repl.add(new InsnNode(Opcodes.DCONST_0));
                            default -> repl.add(new InsnNode(Opcodes.ACONST_NULL));
                        }
                        mn.instructions.insertBefore(indy, repl);
                        mn.instructions.remove(indy);
                        replacedAny = true;
                    }
                }
                if (replacedAny) {
                    peepholePopCleanup(mn, res.classKeyFields);
                    st.deadPrologueStoresRemoved += removeDeadLocalStores(mn, res.classKeyFields);
                    peepholePopCleanup(mn, res.classKeyFields);
                }
            }
        }

        // 2. Clean `<clinit>` (or pure-Java `$jnicClinit`) ZKM init blocks (PKCS5Padding DES, NoPadding DES, LocalIndy init)
        MethodNode clinit = cn.methods.stream()
                .filter(m -> m.name.equals("$jnicClinit") && m.desc.equals("()V") && m.instructions.size() > 0)
                .findFirst().orElse(null);
        if (clinit == null) {
            clinit = cn.methods.stream().filter(m -> m.name.equals("<clinit>") && m.instructions.size() > 0).findFirst().orElse(null);
        }
        if (clinit != null) {
            if (des != null) {
                cleanClinitDes(cn, clinit, des, zkmHelpers, st);
                cleanClinitNoPadding(cn, clinit, des, zkmHelpers, st);
            }
            if (localIndy != null && !hasRemainingKindRefs(cn, des, ZkmDeobfuscator.BsmKind.MEMBER, zkmHelpers)) {
                if (cleanClinitLocalIndy(cn, clinit, localIndy)) {
                    st.clinitLocalIndyCleaned++;
                }
            }
            st.deadPrologueStoresRemoved += removeDeadLocalStores(clinit, res.classKeyFields);
            peepholePopCleanup(clinit, res.classKeyFields);
            removeUnreachable(cn.name, clinit);
        }

        // 3. Remove unreferenced ZKM helpers, fake catch helpers, classKeyField, ZKM cache fields, and LongKey init
        cleanupUnusedZkmArtifacts(cn, clinit, des, localIndy, zkmHelpers, fakeCatchHelpers, res, st);
    }

    static void rewriteMethod(
            ClassNode cn, MethodNode mn, ZkmDeobfuscator.ClassDesInfo des, LocalIndyDecoder localIndy,
            Set<String> fakeCatchHelperKeys, ZkmDeobfuscator.SolveResult res, Stats st) {

        ZkmDeobfuscator.MethodKey mk = new ZkmDeobfuscator.MethodKey(cn.name, mn.name, mn.desc);
        Long clinitKey = (mn.name.equals("<clinit>") || mn.name.equals("$jnicClinit")) ? res.solvedKeys.get(cn.name + "." + mn.name + "()V") : null;
        ZkmDeobfuscator.ParamState ps = res.paramStates.get(mk);
        Map<Integer, ZkmDeobfuscator.ConstVal> overrides = (ps != null) ? ps.asOverrides(mn) : Map.of();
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

        Frame<ZkmDeobfuscator.ConstVal>[] frames;
        try {
            frames = ZkmDeobfuscator.analyzePruned(cn.name, mn, interp);
        } catch (AnalyzerException ex) {
            return;
        }

        ZkmDeobfuscator.KeyPrologue kp = ZkmDeobfuscator.detectKeyPrologue(cn.name, mn, res.classKeyFields);
        AbstractInsnNode[] origInsns = mn.instructions.toArray();
        int nextTempLocal = mn.maxLocals + 4;

        for (int i = 0; i < origInsns.length; i++) {
            Frame<ZkmDeobfuscator.ConstVal> f = frames[i];
            if (f == null) continue;
            AbstractInsnNode ins = origInsns[i];

            // A. Prune provably constant ZKM opaque jumps
            if (ins instanceof JumpInsnNode ji) {
                int op = ji.getOpcode();
                if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) {
                    int prev = i - 1;
                    while (prev >= 0 && origInsns[prev].getOpcode() < 0) prev--;
                    if (prev >= 0) {
                        int prevOp = origInsns[prev].getOpcode();
                        boolean allowed = (prevOp == Opcodes.LCMP)
                                || (prevOp == Opcodes.ILOAD && kp != null && kp.localKeySlots.contains(((VarInsnNode) origInsns[prev]).var));
                        if (allowed) {
                            ZkmDeobfuscator.ConstVal v = f.getStack(f.getStackSize() - 1);
                            if (v.isConst()) {
                                int iv = (int) v.val;
                                boolean taken = switch (op) {
                                    case Opcodes.IFEQ -> iv == 0;
                                    case Opcodes.IFNE -> iv != 0;
                                    case Opcodes.IFLT -> iv < 0;
                                    case Opcodes.IFGE -> iv >= 0;
                                    case Opcodes.IFGT -> iv > 0;
                                    case Opcodes.IFLE -> iv <= 0;
                                    default -> false;
                                };
                                mn.instructions.insertBefore(ji, new InsnNode(Opcodes.POP));
                                if (taken) mn.instructions.set(ji, new JumpInsnNode(Opcodes.GOTO, ji.label));
                                else mn.instructions.remove(ji);
                                st.opaqueJumpsPruned++;
                                continue;
                            }
                        }
                    }
                }
            }

            if (!(ins instanceof InvokeDynamicInsnNode indy)) continue;
            if (!indy.bsm.getOwner().equals(cn.name) || des == null) continue;
            ZkmDeobfuscator.BsmKind kind = des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc());
            if (kind == null) continue;

            // B. Replace STRING indy
            if (kind == ZkmDeobfuscator.BsmKind.STRING) {
                if (des.hasAij) {
                    ZkmDeobfuscator.ConstVal vIdx = f.getStack(f.getStackSize() - 2);
                    ZkmDeobfuscator.ConstVal vKey = f.getStack(f.getStackSize() - 1);
                    if (vKey.isConst() && vIdx.isConst()) {
                        int slot = ((int) vIdx.val ^ (int) (vKey.val & 32767L)) ^ des.slotXor;
                        try {
                            String pt = ZkmDesHelper.decryptString(des.encryptedArray[slot], vKey.val);
                            st.allDecryptedStrings.add(pt);
                            InsnList repl = new InsnList();
                            repl.add(new InsnNode(Opcodes.POP2));
                            repl.add(new InsnNode(Opcodes.POP));
                            repl.add(new LdcInsnNode(pt));
                            mn.instructions.insertBefore(indy, repl);
                            mn.instructions.remove(indy);
                            st.strReplaced++;
                            continue;
                        } catch (Exception ignored) {}
                    } else if (vKey.isConst() && vIdx.kind == ZkmDeobfuscator.ConstVal.Kind.INT_SET) {
                        try {
                            int[] idxs = vIdx.intSet;
                            String[] pts = new String[idxs.length];
                            for (int k = 0; k < idxs.length; k++) {
                                int slot = (idxs[k] ^ (int) (vKey.val & 32767L)) ^ des.slotXor;
                                pts[k] = ZkmDesHelper.decryptString(des.encryptedArray[slot], vKey.val);
                                st.allDecryptedStrings.add(pts[k]);
                            }
                            InsnList repl = new InsnList();
                            repl.add(new InsnNode(Opcodes.POP2));
                            LabelNode endLbl = new LabelNode();
                            LabelNode dfltLbl = new LabelNode();
                            LabelNode[] caseLbls = new LabelNode[idxs.length];
                            for (int k = 0; k < idxs.length; k++) caseLbls[k] = new LabelNode();
                            repl.add(new LookupSwitchInsnNode(dfltLbl, idxs, caseLbls));
                            for (int k = 0; k < idxs.length; k++) {
                                repl.add(caseLbls[k]);
                                repl.add(new LdcInsnNode(pts[k]));
                                repl.add(new JumpInsnNode(Opcodes.GOTO, endLbl));
                            }
                            repl.add(dfltLbl);
                            repl.add(new InsnNode(Opcodes.ACONST_NULL));
                            repl.add(endLbl);
                            mn.instructions.insertBefore(indy, repl);
                            mn.instructions.remove(indy);
                            st.strReplaced++;
                            continue;
                        } catch (Exception ignored) {}
                    }
                }
                // Leave unresolved STRING indy intact for Pass 3 (ZkmFlatteningSolver); Pass 4 handles leftovers!
            }
            // C. Replace INT / LONG indy
            else if (kind == ZkmDeobfuscator.BsmKind.INT || kind == ZkmDeobfuscator.BsmKind.LONG) {
                boolean isLong = (kind == ZkmDeobfuscator.BsmKind.LONG);
                ZkmDeobfuscator.NumTableInfo nti = isLong ? des.longTable : des.intTable;
                if (nti != null) {
                    ZkmDeobfuscator.ConstVal vIdx = f.getStack(f.getStackSize() - 2);
                    ZkmDeobfuscator.ConstVal vKey = f.getStack(f.getStackSize() - 1);
                    if (vKey.isConst() && vIdx.isConst()) {
                        int slot = ((int) vIdx.val ^ (int) (vKey.val & 32767L)) ^ nti.slotXor;
                        if (slot >= 0 && slot < nti.table.length) {
                            try {
                                long dec = ZkmDesHelper.decryptLongNoPadding(nti.table[slot], vKey.val);
                                InsnList repl = new InsnList();
                                repl.add(new InsnNode(Opcodes.POP2));
                                repl.add(new InsnNode(Opcodes.POP));
                                repl.add(isLong ? makeLongInsn(dec) : makeIntInsn((int) dec));
                                mn.instructions.insertBefore(indy, repl);
                                mn.instructions.remove(indy);
                                st.numReplaced++;
                                continue;
                            } catch (Exception ignored) {}
                        }
                    } else if (vKey.isConst() && vIdx.kind == ZkmDeobfuscator.ConstVal.Kind.INT_SET) {
                        try {
                            int[] idxs = vIdx.intSet;
                            long[] decs = new long[idxs.length];
                            for (int k = 0; k < idxs.length; k++) {
                                int slot = (idxs[k] ^ (int) (vKey.val & 32767L)) ^ nti.slotXor;
                                decs[k] = ZkmDesHelper.decryptLongNoPadding(nti.table[slot], vKey.val);
                            }
                            InsnList repl = new InsnList();
                            repl.add(new InsnNode(Opcodes.POP2));
                            LabelNode endLbl = new LabelNode();
                            LabelNode dfltLbl = new LabelNode();
                            LabelNode[] caseLbls = new LabelNode[idxs.length];
                            for (int k = 0; k < idxs.length; k++) caseLbls[k] = new LabelNode();
                            repl.add(new LookupSwitchInsnNode(dfltLbl, idxs, caseLbls));
                            for (int k = 0; k < idxs.length; k++) {
                                repl.add(caseLbls[k]);
                                repl.add(isLong ? makeLongInsn(decs[k]) : makeIntInsn((int) decs[k]));
                                repl.add(new JumpInsnNode(Opcodes.GOTO, endLbl));
                            }
                            repl.add(dfltLbl);
                            repl.add(new InsnNode(isLong ? Opcodes.LCONST_0 : Opcodes.ICONST_0));
                            repl.add(endLbl);
                            mn.instructions.insertBefore(indy, repl);
                            mn.instructions.remove(indy);
                            st.numReplaced++;
                            continue;
                        } catch (Exception ignored) {}
                    }
                }
                // Leave unresolved INT/LONG indy intact for Pass 3 (ZkmFlatteningSolver)!
            }
            // D. Replace per-class MEMBER indy via LocalIndyDecoder
            else if (kind == ZkmDeobfuscator.BsmKind.MEMBER) {
                if (localIndy != null) {
                    ZkmDeobfuscator.ConstVal vK1 = f.getStack(f.getStackSize() - 2);
                    ZkmDeobfuscator.ConstVal vK2 = f.getStack(f.getStackSize() - 1);
                    if (vK1.isConst() && vK2.isConst()) {
                        try {
                            LocalIndyDecoder.ResolvedMember rm = localIndy.resolve(indy.name.charAt(0), vK1.val, vK2.val, res.interfaces);
                            // Also check JDK interfaces dynamically so List/Map/Iterator/etc. get INVOKEINTERFACE!
                            if (!rm.isField && rm.opcode == Opcodes.INVOKEVIRTUAL && ZkmDeobfuscator.isInterfaceDynamic(rm.owner, res.interfaces)) {
                                rm = new LocalIndyDecoder.ResolvedMember(Opcodes.INVOKEINTERFACE, rm.owner, rm.name, rm.desc, false);
                            }
                            nextTempLocal = replaceMemberIndy(mn, indy, rm, nextTempLocal, res.superTypes);
                            st.indyReplaced++;
                            continue;
                        } catch (Exception ignored) {}
                    }
                }
                // Leave unresolved MEMBER indy intact for Pass 3 (ZkmFlatteningSolver)!
            }
        }

        mn.maxLocals = Math.max(mn.maxLocals, nextTempLocal + 4);
        mn.maxStack = Math.max(mn.maxStack, 32);

        // E. Strip fake ZKM catch blocks
        stripFakeCatchBlocks(cn.name, mn, fakeCatchHelperKeys, des, st);

        // F. Remove unreachable code & empty/unreachable try-catch blocks
        removeUnreachable(cn.name, mn);

        // G. Peephole stack-pop cleanup
        peepholePopCleanup(mn, res.classKeyFields);

        // H. Remove dead ZKM key-prologue local stores
        st.deadPrologueStoresRemoved += removeDeadLocalStores(mn, res.classKeyFields);
        peepholePopCleanup(mn, res.classKeyFields);
    }

    static int replaceMemberIndy(MethodNode mn, InvokeDynamicInsnNode indy, LocalIndyDecoder.ResolvedMember rm,
            int nextTempLocal, Map<String, List<String>> superTypes) {
        InsnList repl = new InsnList();
        repl.add(new InsnNode(Opcodes.POP2));
        repl.add(new InsnNode(Opcodes.POP2));

        Type[] fullIndyArgs = Type.getArgumentTypes(indy.desc);
        int nValArgs = fullIndyArgs.length - 2;
        Type[] targetTypes;
        if (rm.isField) {
            targetTypes = switch (rm.opcode) {
                case Opcodes.GETSTATIC -> new Type[0];
                case Opcodes.PUTSTATIC -> new Type[]{Type.getType(rm.desc)};
                case Opcodes.GETFIELD -> new Type[]{Type.getObjectType(rm.owner)};
                default -> new Type[]{Type.getObjectType(rm.owner), Type.getType(rm.desc)};
            };
        } else {
            Type[] mArgs = Type.getArgumentTypes(rm.desc);
            if (rm.opcode == Opcodes.INVOKESTATIC) {
                targetTypes = mArgs;
            } else {
                targetTypes = new Type[mArgs.length + 1];
                targetTypes[0] = Type.getObjectType(rm.owner);
                System.arraycopy(mArgs, 0, targetTypes, 1, mArgs.length);
            }
        }

        int firstCastIdx = -1;
        boolean[] needsCast = new boolean[Math.min(nValArgs, targetTypes.length)];
        for (int j = 0; j < needsCast.length; j++) {
            Type src = fullIndyArgs[j];
            Type dst = targetTypes[j];
            if ((dst.getSort() == Type.OBJECT || dst.getSort() == Type.ARRAY)
                    && !dst.getInternalName().equals("java/lang/Object")
                    && !isAssignable(src, dst, superTypes)) {
                needsCast[j] = true;
                if (firstCastIdx < 0) firstCastIdx = j;
            }
        }

        if (firstCastIdx >= 0) {
            if (firstCastIdx == needsCast.length - 1) {
                repl.add(new TypeInsnNode(Opcodes.CHECKCAST, targetTypes[firstCastIdx].getInternalName()));
            } else {
                int count = needsCast.length - 1 - firstCastIdx;
                int[] temps = new int[count];
                for (int k = 0; k < count; k++) {
                    int argIdx = needsCast.length - 1 - k;
                    Type t = fullIndyArgs[argIdx];
                    temps[k] = nextTempLocal;
                    nextTempLocal += t.getSize();
                    repl.add(new VarInsnNode(t.getOpcode(Opcodes.ISTORE), temps[k]));
                }
                repl.add(new TypeInsnNode(Opcodes.CHECKCAST, targetTypes[firstCastIdx].getInternalName()));
                for (int k = count - 1; k >= 0; k--) {
                    int argIdx = needsCast.length - 1 - k;
                    Type t = fullIndyArgs[argIdx];
                    repl.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), temps[k]));
                    if (needsCast[argIdx]) {
                        repl.add(new TypeInsnNode(Opcodes.CHECKCAST, targetTypes[argIdx].getInternalName()));
                    }
                }
            }
        }

        if (rm.isField) {
            repl.add(new FieldInsnNode(rm.opcode, rm.owner, rm.name, rm.desc));
        } else {
            repl.add(new MethodInsnNode(rm.opcode, rm.owner, rm.name, rm.desc, rm.opcode == Opcodes.INVOKEINTERFACE));
        }

        Type indyRet = Type.getReturnType(indy.desc);
        Type rmRet = rm.isField
                ? ((rm.opcode == Opcodes.PUTFIELD || rm.opcode == Opcodes.PUTSTATIC) ? Type.VOID_TYPE : Type.getType(rm.desc))
                : Type.getReturnType(rm.desc);
        if ((indyRet.getSort() == Type.OBJECT || indyRet.getSort() == Type.ARRAY)
                && !indyRet.getInternalName().equals("java/lang/Object")
                && !isAssignable(rmRet, indyRet, superTypes)) {
            repl.add(new TypeInsnNode(Opcodes.CHECKCAST, indyRet.getInternalName()));
        }

        mn.instructions.insertBefore(indy, repl);
        mn.instructions.remove(indy);
        return nextTempLocal;
    }

    static boolean isAssignable(Type src, Type dst, Map<String, List<String>> superTypes) {
        if (src.equals(dst)) return true;
        if (dst.getSort() == Type.OBJECT && dst.getInternalName().equals("java/lang/Object")) return true;
        if (src.getSort() != Type.OBJECT || dst.getSort() != Type.OBJECT) return false;
        String target = dst.getInternalName();
        Deque<String> q = new ArrayDeque<>();
        Set<String> vis = new HashSet<>();
        q.add(src.getInternalName());
        vis.add(src.getInternalName());
        while (!q.isEmpty()) {
            String cur = q.poll();
            if (cur.equals(target)) return true;
            for (String sup : superTypes.getOrDefault(cur, List.of())) {
                if (vis.add(sup)) q.add(sup);
            }
        }
        return false;
    }

    static boolean isFakeCatchHelper(MethodNode m) {
        if ((m.access & Opcodes.ACC_STATIC) == 0) return false;
        Type[] args = Type.getArgumentTypes(m.desc);
        Type ret = Type.getReturnType(m.desc);
        if (args.length != 1 || !args[0].equals(ret) || ret.getSort() != Type.OBJECT) return false;
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
        return ri.size() == 2
                && ri.get(0) instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ALOAD && vi.var == 0
                && ri.get(1).getOpcode() == Opcodes.ARETURN;
    }

    static boolean isZkmHelper(String owner, MethodNode m, ZkmDeobfuscator.ClassDesInfo des, LocalIndyDecoder localIndy) {
        if ((m.access & Opcodes.ACC_STATIC) == 0) return false;
        String key = m.name + m.desc;
        if (localIndy != null && localIndy.helperMethodKeys.contains(key)) return true;
        if (des != null && des.bsmKinds.containsKey(key)) return true;
        if (m.desc.equals("(IJ)Ljava/lang/String;") && ZkmDeobfuscator.containsLdc(m, "DES/CBC/PKCS5Padding")) return true;
        if ((m.desc.equals("(IJ)I") || m.desc.equals("(IJ)J")) && ZkmDeobfuscator.containsLdc(m, "DES/CBC/NoPadding")) return true;
        if (m.desc.equals("([B)Ljava/lang/String;") && m.instructions.size() < 90) {
            boolean hasNewChar = false, hasNewStr = false;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof IntInsnNode ii && ii.getOpcode() == Opcodes.NEWARRAY && ii.operand == Opcodes.T_CHAR) hasNewChar = true;
                if (ins instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.NEW && ti.desc.equals("java/lang/String")) hasNewStr = true;
            }
            if (hasNewChar && hasNewStr) return true;
        }
        if (m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;")
                || m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)I")
                || m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/invoke/MutableCallSite;Ljava/lang/String;[Ljava/lang/Object;)J")
                || m.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;")) {
            return true;
        }
        return false;
    }

    static boolean isInsideFakeCatchIndy(MethodNode mn, InvokeDynamicInsnNode indy) {
        if (mn.tryCatchBlocks == null) return false;
        AbstractInsnNode next = nextReal(indy);
        if (next == null || next.getOpcode() != Opcodes.ATHROW) return false;
        for (TryCatchBlockNode tcb : mn.tryCatchBlocks) {
            AbstractInsnNode cur = nextReal(tcb.handler);
            for (int k = 0; k < 4 && cur != null; k++) {
                if (cur == indy) return true;
                cur = nextReal(cur);
            }
        }
        return false;
    }

    static void stripFakeCatchBlocks(String owner, MethodNode mn, Set<String> fakeCatchHelperKeys,
            ZkmDeobfuscator.ClassDesInfo des, Stats st) {
        if (mn.tryCatchBlocks == null || mn.tryCatchBlocks.isEmpty()) return;
        Iterator<TryCatchBlockNode> it = mn.tryCatchBlocks.iterator();
        while (it.hasNext()) {
            TryCatchBlockNode tcb = it.next();
            AbstractInsnNode n0 = nextReal(tcb.handler);
            if (n0 == null) continue;
            AbstractInsnNode cur = n0;
            if (cur.getOpcode() == Opcodes.CHECKCAST) cur = nextReal(cur);
            if (cur instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                    && mi.owner.equals(owner) && fakeCatchHelperKeys.contains(mi.name + mi.desc)) {
                AbstractInsnNode after = nextReal(cur);
                if (after != null && after.getOpcode() == Opcodes.CHECKCAST) after = nextReal(after);
                if (after != null && after.getOpcode() == Opcodes.ATHROW) {
                    it.remove();
                    st.fakeCatchesRemoved++;
                    continue;
                }
            }
            // Unresolved local MEMBER indy inside dead catch handler
            AbstractInsnNode scan = cur;
            boolean foundIndyThrow = false;
            for (int k = 0; k < 6 && scan != null; k++) {
                if (scan instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(owner)
                        && des != null && des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc()) == ZkmDeobfuscator.BsmKind.MEMBER) {
                    AbstractInsnNode after = nextReal(scan);
                    if (after != null && after.getOpcode() == Opcodes.ATHROW) {
                        foundIndyThrow = true;
                        break;
                    }
                }
                int op = scan.getOpcode();
                if (op != Opcodes.LDC && op != Opcodes.LLOAD && op != Opcodes.LXOR && op != Opcodes.POP2 && op != Opcodes.GETSTATIC) break;
                scan = nextReal(scan);
            }
            if (foundIndyThrow) {
                it.remove();
                st.fakeCatchesRemoved++;
            }
        }
    }

    static void removeUnreachable(String owner, MethodNode mn) {
        if (mn.instructions.size() == 0) return;
        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<>(new BasicInterpreter()).analyze(owner, mn);
        } catch (AnalyzerException ex) {
            return;
        }
        AbstractInsnNode[] insns = mn.instructions.toArray();
        for (int i = 0; i < insns.length; i++) {
            if (frames[i] == null && insns[i].getOpcode() >= 0) {
                mn.instructions.remove(insns[i]);
            }
        }
        if (mn.tryCatchBlocks != null) {
            Iterator<TryCatchBlockNode> it = mn.tryCatchBlocks.iterator();
            while (it.hasNext()) {
                TryCatchBlockNode tcb = it.next();
                int sIdx = mn.instructions.indexOf(tcb.start);
                int eIdx = mn.instructions.indexOf(tcb.end);
                int hIdx = mn.instructions.indexOf(tcb.handler);
                if (sIdx < 0 || eIdx < 0 || hIdx < 0 || sIdx >= eIdx) {
                    it.remove();
                    continue;
                }
                boolean hasReal = false;
                for (AbstractInsnNode c = tcb.start; c != null && c != tcb.end; c = c.getNext()) {
                    if (c.getOpcode() >= 0) { hasReal = true; break; }
                }
                if (!hasReal || nextReal(tcb.handler) == null) it.remove();
            }
        }
    }

    static void peepholePopCleanup(MethodNode mn, Map<String, Long> classKeyFields) {
        boolean changed = true;
        int guard = 0;
        while (changed && guard++ < 40) {
            changed = false;
            AbstractInsnNode cur = mn.instructions.getFirst();
            while (cur != null) {
                AbstractInsnNode next = cur.getNext();
                int op = cur.getOpcode();
                if (op == Opcodes.POP || op == Opcodes.POP2) {
                    AbstractInsnNode prev = prevSameBlock(cur);
                    if (prev != null) {
                        int pop = prev.getOpcode();
                        if (op == Opcodes.POP) {
                            if (isPurePush1(prev) || pop == Opcodes.DUP) {
                                mn.instructions.remove(prev); mn.instructions.remove(cur); changed = true;
                            } else if (pop == Opcodes.I2C || pop == Opcodes.I2S || pop == Opcodes.I2B || pop == Opcodes.INEG) {
                                mn.instructions.remove(prev); changed = true;
                            } else if (pop == Opcodes.L2I) {
                                mn.instructions.remove(prev); mn.instructions.set(cur, new InsnNode(Opcodes.POP2)); changed = true;
                            } else if (pop == Opcodes.LCMP) {
                                mn.instructions.remove(prev);
                                mn.instructions.insertBefore(cur, new InsnNode(Opcodes.POP2));
                                mn.instructions.set(cur, new InsnNode(Opcodes.POP2));
                                changed = true;
                            } else if (pop == Opcodes.IADD || pop == Opcodes.ISUB || pop == Opcodes.IXOR || pop == Opcodes.IOR || pop == Opcodes.IAND) {
                                mn.instructions.remove(prev); mn.instructions.insertBefore(cur, new InsnNode(Opcodes.POP)); changed = true;
                            } else if (prev instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKEVIRTUAL
                                    && mi.owner.equals("java/lang/String") && mi.name.equals("hashCode") && mi.desc.equals("()I")) {
                                AbstractInsnNode prev2 = prevSameBlock(prev);
                                if (prev2 instanceof LdcInsnNode ldc && ldc.cst instanceof String) {
                                    mn.instructions.remove(prev2); mn.instructions.remove(prev); mn.instructions.remove(cur); changed = true;
                                }
                            }
                        } else {
                            if (isPurePush2(prev, classKeyFields) || pop == Opcodes.DUP2) {
                                mn.instructions.remove(prev); mn.instructions.remove(cur); changed = true;
                            } else if (pop == Opcodes.I2L) {
                                mn.instructions.remove(prev); mn.instructions.set(cur, new InsnNode(Opcodes.POP)); changed = true;
                            } else if (pop == Opcodes.LXOR || pop == Opcodes.LOR || pop == Opcodes.LAND || pop == Opcodes.LADD || pop == Opcodes.LSUB) {
                                mn.instructions.remove(prev); mn.instructions.insertBefore(cur, new InsnNode(Opcodes.POP2)); changed = true;
                            } else if (pop == Opcodes.LREM) {
                                AbstractInsnNode prev2 = prevSameBlock(prev);
                                if (prev2 instanceof LdcInsnNode ldc && ldc.cst instanceof Long lv && lv != 0L) {
                                    mn.instructions.remove(prev2); mn.instructions.remove(prev); changed = true;
                                }
                            } else if (pop == Opcodes.LSHL || pop == Opcodes.LSHR || pop == Opcodes.LUSHR) {
                                mn.instructions.remove(prev); mn.instructions.insertBefore(cur, new InsnNode(Opcodes.POP)); changed = true;
                            } else if (isPurePush1(prev)) {
                                AbstractInsnNode prev2 = prevSameBlock(prev);
                                if (prev2 != null && isPurePush1(prev2)) {
                                    mn.instructions.remove(prev2); mn.instructions.remove(prev); mn.instructions.remove(cur); changed = true;
                                }
                            }
                        }
                    }
                }
                cur = next;
            }
        }
    }

    static int removeDeadLocalStores(MethodNode mn, Map<String, Long> classKeyFields) {
        int removed = 0;
        for (int pass = 0; pass < 8; pass++) {
            Map<Integer, Integer> readCounts = new HashMap<>();
            for (AbstractInsnNode ins : mn.instructions) {
                int op = ins.getOpcode();
                if (op == Opcodes.ILOAD || op == Opcodes.LLOAD || op == Opcodes.FLOAD || op == Opcodes.DLOAD || op == Opcodes.ALOAD) {
                    readCounts.merge(((VarInsnNode) ins).var, 1, Integer::sum);
                } else if (op == Opcodes.IINC) {
                    readCounts.merge(((IincInsnNode) ins).var, 2, Integer::sum);
                }
            }
            int passRemoved = 0;
            for (AbstractInsnNode ins : mn.instructions.toArray()) {
                int op = ins.getOpcode();
                if (op == Opcodes.LSTORE || op == Opcodes.ISTORE) {
                    int v = ((VarInsnNode) ins).var;
                    int reads = readCounts.getOrDefault(v, 0);
                    if (reads == 0) {
                        mn.instructions.set(ins, new InsnNode(op == Opcodes.LSTORE ? Opcodes.POP2 : Opcodes.POP));
                        passRemoved++;
                    } else if (op == Opcodes.LSTORE && reads == 1) {
                        AbstractInsnNode p1 = prevSameBlock(ins);
                        AbstractInsnNode p2 = (p1 != null) ? prevSameBlock(p1) : null;
                        AbstractInsnNode p3 = (p2 != null) ? prevSameBlock(p2) : null;
                        if (p1 != null && p1.getOpcode() == Opcodes.LXOR && p2 != null && p3 != null) {
                            boolean selfXor = (p2 instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD && lv.var == v && isPurePush2(p3, classKeyFields))
                                    || (p3 instanceof VarInsnNode lv2 && lv2.getOpcode() == Opcodes.LLOAD && lv2.var == v && isPurePush2(p2, classKeyFields));
                            if (selfXor) {
                                mn.instructions.remove(p3); mn.instructions.remove(p2); mn.instructions.remove(p1); mn.instructions.remove(ins);
                                passRemoved++;
                            }
                        }
                    }
                }
            }
            if (passRemoved == 0) break;
            removed += passRemoved;
            peepholePopCleanup(mn, classKeyFields);
        }
        return removed;
    }

    static AbstractInsnNode prevSameBlock(AbstractInsnNode ins) {
        AbstractInsnNode p = ins.getPrevious();
        while (p != null) {
            if (p instanceof LabelNode) return null;
            if (p.getOpcode() >= 0) return p;
            p = p.getPrevious();
        }
        return null;
    }

    static boolean isPurePush1(AbstractInsnNode ins) {
        int op = ins.getOpcode();
        if ((op >= Opcodes.ACONST_NULL && op <= Opcodes.ICONST_5)
                || op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2
                || op == Opcodes.BIPUSH || op == Opcodes.SIPUSH
                || op == Opcodes.ILOAD || op == Opcodes.FLOAD || op == Opcodes.ALOAD) return true;
        if (op == Opcodes.LDC) {
            Object c = ((LdcInsnNode) ins).cst;
            return !(c instanceof Long) && !(c instanceof Double);
        }
        return false;
    }

    static boolean isPurePush2(AbstractInsnNode ins, Map<String, Long> classKeyFields) {
        int op = ins.getOpcode();
        if (op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1 || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1
                || op == Opcodes.LLOAD || op == Opcodes.DLOAD) return true;
        if (op == Opcodes.LDC) {
            Object c = ((LdcInsnNode) ins).cst;
            return (c instanceof Long) || (c instanceof Double);
        }
        if (op == Opcodes.GETSTATIC) {
            FieldInsnNode fi = (FieldInsnNode) ins;
            return fi.desc.equals("J") && classKeyFields.containsKey(fi.owner + "." + fi.name);
        }
        return false;
    }

    /** Clean DES/CBC/PKCS5Padding init block in `<clinit>` (both hasAij and direct-DES). */
    static void cleanClinitDes(ClassNode cn, MethodNode clinit, ZkmDeobfuscator.ClassDesInfo des,
            Set<MethodNode> zkmHelpers, Stats st) {
        if (des.clinitDirectStrings != null) st.allDecryptedStrings.addAll(des.clinitDirectStrings);

        AbstractInsnNode desStart = null;
        for (AbstractInsnNode ins : clinit.instructions) {
            if (ins instanceof LdcInsnNode l && "DES/CBC/PKCS5Padding".equals(l.cst)) { desStart = ins; break; }
        }
        if (desStart == null) return;

        // Find the first "ISO-8859-1" AFTER desStart (and before any "DES/CBC/NoPadding"!)
        AbstractInsnNode isoLdc = null;
        for (AbstractInsnNode cur = desStart.getNext(); cur != null; cur = cur.getNext()) {
            if (cur instanceof LdcInsnNode l) {
                if ("DES/CBC/NoPadding".equals(l.cst)) break;
                if ("ISO-8859-1".equals(l.cst)) isoLdc = cur;
            }
        }
        if (isoLdc == null) return;

        // Walk forward from isoLdc to end of decrypt subroutine (first GOTO/TABLESWITCH/LOOKUPSWITCH after String.intern())
        AbstractInsnNode cur = isoLdc;
        boolean sawIntern = false;
        AbstractInsnNode subrEnd = null;
        while (cur != null) {
            if (cur instanceof MethodInsnNode mi && mi.name.equals("intern")) sawIntern = true;
            if (sawIntern && (cur.getOpcode() == Opcodes.GOTO || cur instanceof TableSwitchInsnNode || cur instanceof LookupSwitchInsnNode)) {
                subrEnd = cur;
                break;
            }
            cur = cur.getNext();
        }
        if (subrEnd == null) return;

        LabelNode lAfter = null;
        for (AbstractInsnNode p = subrEnd.getNext(); p != null; p = p.getNext()) {
            if (p instanceof LabelNode ln) { lAfter = ln; break; }
            if (p.getOpcode() >= 0) break;
        }
        if (lAfter == null) return;

        AbstractInsnNode blockBegin = desStart;

        if (des.hasAij) {
            if (hasRemainingKindRefs(cn, des, ZkmDeobfuscator.BsmKind.STRING, zkmHelpers)) return;
            // Remove preceding HashMap init if immediately before blockBegin AND no numTable uses it
            if (des.intTable == null && des.longTable == null) {
                blockBegin = maybeIncludePrecedingHashMapInit(cn.name, blockBegin);
            }
            removeInsnRange(clinit.instructions, blockBegin, lAfter);
            st.clinitDesCleaned++;
            return;
        }

        // Direct-DES (`!des.hasAij`): single string OR String[] array
        List<String> strs = des.clinitDirectStrings;
        if (strs == null || strs.isEmpty()) return;

        boolean isArray = false;
        String targetField = null;
        int targetLocal = -1;
        for (AbstractInsnNode x = desStart; x != null && x != subrEnd; x = x.getNext()) {
            if (x instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY && ti.desc.equals("java/lang/String")) {
                isArray = true;
            }
        }

        if (!isArray && strs.size() == 1) {
            for (AbstractInsnNode x = desStart; x != null && x != isoLdc; x = x.getNext()) {
                if (x instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO && ji.label == lAfter) {
                    AbstractInsnNode store = prevReal(ji);
                    if (store instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                            && fi.owner.equals(cn.name) && fi.desc.equals("Ljava/lang/String;")) {
                        targetField = fi.name;
                    } else if (store instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ASTORE) {
                        targetLocal = vi.var;
                    }
                    break;
                }
            }
            if (targetField != null) {
                String pt = strs.get(0);
                FieldNode fn = findField(cn, targetField, "Ljava/lang/String;");
                boolean canInline = fn != null && (fn.access & Opcodes.ACC_PRIVATE) != 0
                        && (fn.access & Opcodes.ACC_STATIC) != 0 && countFieldWrites(cn, targetField, clinit) == 0;
                removeInsnRange(clinit.instructions, blockBegin, lAfter);
                if (canInline) {
                    st.clinitDirectInlined += inlineStaticStringField(cn, targetField, pt);
                    cn.fields.remove(fn);
                } else {
                    InsnList rep = new InsnList();
                    rep.add(new LdcInsnNode(pt));
                    rep.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, targetField, "Ljava/lang/String;"));
                    clinit.instructions.insertBefore(lAfter, rep);
                }
                st.clinitDesCleaned++;
            } else if (targetLocal >= 0) {
                String pt = strs.get(0);
                removeInsnRange(clinit.instructions, blockBegin, lAfter);
                InsnList rep = new InsnList();
                rep.add(new LdcInsnNode(pt));
                rep.add(new VarInsnNode(Opcodes.ASTORE, targetLocal));
                clinit.instructions.insertBefore(lAfter, rep);
                st.clinitDesCleaned++;
            }
        } else if (isArray) {
            for (AbstractInsnNode x = desStart; x != null && x != isoLdc; x = x.getNext()) {
                if (x instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO && ji.label == lAfter) {
                    AbstractInsnNode store = prevReal(ji);
                    if (store instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                            && fi.owner.equals(cn.name) && fi.desc.equals("[Ljava/lang/String;")) {
                        targetField = fi.name;
                    } else if (store instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ASTORE) {
                        targetLocal = vi.var;
                    }
                    break;
                }
            }
            if (targetField == null && targetLocal < 0) {
                for (AbstractInsnNode x = lAfter; x != null; x = x.getNext()) {
                    if (x instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ALOAD) {
                        AbstractInsnNode n1 = nextReal(vi);
                        AbstractInsnNode n2 = nextReal(n1);
                        if (n1 != null && ZkmLongKeyEngine.getIntConst(n1) != null && n2 != null && n2.getOpcode() == Opcodes.AALOAD) {
                            targetLocal = vi.var;
                            break;
                        }
                    }
                }
            }
            if (targetField == null && targetLocal < 0) {
                for (AbstractInsnNode x = desStart; x != null && x != isoLdc; x = x.getNext()) {
                    if (x instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY && ti.desc.equals("java/lang/String")) {
                        AbstractInsnNode nxt = nextReal(ti);
                        if (nxt instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.ASTORE) {
                            targetLocal = vi.var;
                            break;
                        }
                    }
                }
            }
            if (targetField != null) {
                FieldNode fn = findField(cn, targetField, "[Ljava/lang/String;");
                boolean allConstIdx = fn != null && (fn.access & Opcodes.ACC_PRIVATE) != 0
                        && countFieldWrites(cn, targetField, clinit) == 0
                        && canInlineStaticStringArray(cn, targetField, strs.size());
                removeInsnRange(clinit.instructions, blockBegin, lAfter);
                if (allConstIdx) {
                    st.clinitDirectInlined += inlineStaticStringArray(cn, targetField, strs);
                    cn.fields.remove(fn);
                } else {
                    InsnList rep = buildPlainStringArray(strs);
                    rep.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, targetField, "[Ljava/lang/String;"));
                    clinit.instructions.insertBefore(lAfter, rep);
                }
                st.clinitDesCleaned++;
            } else if (targetLocal >= 0) {
                removeInsnRange(clinit.instructions, blockBegin, lAfter);
                if (canInlineLocalStringArray(clinit, lAfter, targetLocal, strs.size())) {
                    st.clinitDirectInlined += inlineLocalStringArray(clinit, lAfter, targetLocal, strs);
                } else {
                    InsnList rep = buildPlainStringArray(strs);
                    rep.add(new VarInsnNode(Opcodes.ASTORE, targetLocal));
                    clinit.instructions.insertBefore(lAfter, rep);
                }
                st.clinitDesCleaned++;
            }
        }
    }

    /** Clean ALL `DES/CBC/NoPadding` long[] init blocks in `<clinit>` when no INT/LONG indys remain. */
    static void cleanClinitNoPadding(ClassNode cn, MethodNode clinit, ZkmDeobfuscator.ClassDesInfo des,
            Set<MethodNode> zkmHelpers, Stats st) {
        if (des.numArrayFields.isEmpty()) return;
        if (hasRemainingKindRefs(cn, des, ZkmDeobfuscator.BsmKind.INT, zkmHelpers)) return;
        if (hasRemainingKindRefs(cn, des, ZkmDeobfuscator.BsmKind.LONG, zkmHelpers)) return;

        // Repeatedly find and strip each `DES/CBC/NoPadding` block
        for (int guard = 0; guard < 4; guard++) {
            AbstractInsnNode noPadStart = null;
            for (AbstractInsnNode ins : clinit.instructions) {
                if (ins instanceof LdcInsnNode l && "DES/CBC/NoPadding".equals(l.cst)) { noPadStart = ins; break; }
            }
            if (noPadStart == null) break;

            // Find the PUTSTATIC to one of `des.numArrayFields` followed closely by GOTO lAfter
            LabelNode lAfter = null;
            boolean sawNumPut = false;
            for (AbstractInsnNode cur = noPadStart.getNext(); cur != null; cur = cur.getNext()) {
                if (cur instanceof LdcInsnNode l2 && "DES/CBC/NoPadding".equals(l2.cst)) break;
                if (cur instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(cn.name) && fi.desc.equals("[J") && des.numArrayFields.contains(fi.name)) {
                    sawNumPut = true;
                } else if (sawNumPut && cur instanceof JumpInsnNode ji && ji.getOpcode() == Opcodes.GOTO) {
                    lAfter = ji.label;
                    break;
                }
            }
            if (lAfter == null) break;

            // Verify lAfter appears AFTER noPadStart in instruction order
            int sIdx = clinit.instructions.indexOf(noPadStart);
            int eIdx = clinit.instructions.indexOf(lAfter);
            if (sIdx < 0 || eIdx <= sIdx) break;

            AbstractInsnNode blockBegin = noPadStart;
            if (!hasRemainingKindRefs(cn, des, ZkmDeobfuscator.BsmKind.STRING, zkmHelpers)) {
                blockBegin = maybeIncludePrecedingHashMapInit(cn.name, blockBegin);
            }
            removeInsnRange(clinit.instructions, blockBegin, lAfter);
            st.clinitNoPadCleaned++;
        }
    }

    /** Clean LocalIndy `<clinit>` init: `ANEWARRAY Object; PUTSTATIC objArr; ANEWARRAY String; PUTSTATIC strArr; INVOKESTATIC a()V`. */
    static boolean cleanClinitLocalIndy(ClassNode cn, MethodNode clinit, LocalIndyDecoder localIndy) {
        boolean cleaned = false;
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(clinit.instructions);
        for (int i = 0; i < ri.size(); i++) {
            AbstractInsnNode ins = ri.get(i);
            // Pattern 1: <intConst>; ANEWARRAY Object/String; PUTSTATIC objArrayField/strArrayField
            if (i + 2 < ri.size()
                    && ZkmLongKeyEngine.getIntConst(ins) != null
                    && ri.get(i + 1) instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.ANEWARRAY
                    && ri.get(i + 2) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                    && fi.owner.equals(cn.name)
                    && ((fi.name.equals(localIndy.objArrayField) && fi.desc.equals("[Ljava/lang/Object;"))
                        || (fi.name.equals(localIndy.strArrayField) && fi.desc.equals("[Ljava/lang/String;")))) {
                clinit.instructions.remove(ins);
                clinit.instructions.remove(ri.get(i + 1));
                clinit.instructions.remove(ri.get(i + 2));
                i += 2;
                cleaned = true;
            }
            // Pattern 2: INVOKESTATIC cn.<initMethod>()V where `<initMethod>()V` is in localIndy.helperMethodKeys
            else if (ins instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESTATIC
                    && mi.owner.equals(cn.name) && mi.desc.equals("()V")
                    && localIndy.helperMethodKeys.contains(mi.name + mi.desc)) {
                clinit.instructions.remove(ins);
                cleaned = true;
            }
        }
        return cleaned;
    }

    static AbstractInsnNode maybeIncludePrecedingHashMapInit(String owner, AbstractInsnNode blockBegin) {
        AbstractInsnNode hp = prevReal(blockBegin);
        if (hp instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                && fi.owner.equals(owner) && fi.desc.equals("Ljava/util/Map;")) {
            AbstractInsnNode h1 = prevReal(fi);
            AbstractInsnNode h2 = prevReal(h1);
            AbstractInsnNode h3 = prevReal(h2);
            AbstractInsnNode h4 = prevReal(h3);
            if (h4 instanceof TypeInsnNode ti && ti.getOpcode() == Opcodes.NEW && ti.desc.equals("java/util/HashMap")) {
                return h4;
            }
        }
        return blockBegin;
    }

    static InsnList buildPlainStringArray(List<String> strs) {
        InsnList list = new InsnList();
        list.add(makeIntInsn(strs.size()));
        list.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        for (int i = 0; i < strs.size(); i++) {
            list.add(new InsnNode(Opcodes.DUP));
            list.add(makeIntInsn(i));
            list.add(new LdcInsnNode(strs.get(i)));
            list.add(new InsnNode(Opcodes.AASTORE));
        }
        return list;
    }

    static AbstractInsnNode makeIntInsn(int v) {
        if (v >= -1 && v <= 5) return new InsnNode(Opcodes.ICONST_0 + v);
        if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, v);
        if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, v);
        return new LdcInsnNode(v);
    }

    static AbstractInsnNode makeLongInsn(long v) {
        if (v == 0L) return new InsnNode(Opcodes.LCONST_0);
        if (v == 1L) return new InsnNode(Opcodes.LCONST_1);
        return new LdcInsnNode(v);
    }

    static boolean canInlineLocalStringArray(MethodNode clinit, AbstractInsnNode start, int localSlot, int arrLen) {
        int uses = 0;
        for (AbstractInsnNode c = start; c != null; c = c.getNext()) {
            if (c instanceof VarInsnNode vi && vi.var == localSlot) {
                if (vi.getOpcode() == Opcodes.ASTORE) return true;
                if (vi.getOpcode() != Opcodes.ALOAD) return false;
                AbstractInsnNode n1 = nextReal(vi);
                AbstractInsnNode n2 = nextReal(n1);
                Integer idx = (n1 != null) ? ZkmLongKeyEngine.getIntConst(n1) : null;
                if (idx == null || idx < 0 || idx >= arrLen || n2 == null || n2.getOpcode() != Opcodes.AALOAD) return false;
                uses++;
            }
        }
        return uses > 0;
    }

    static int inlineLocalStringArray(MethodNode clinit, AbstractInsnNode start, int localSlot, List<String> strs) {
        int count = 0;
        AbstractInsnNode c = start;
        while (c != null) {
            AbstractInsnNode nxt = c.getNext();
            if (c instanceof VarInsnNode vi && vi.var == localSlot) {
                if (vi.getOpcode() == Opcodes.ASTORE) break;
                if (vi.getOpcode() == Opcodes.ALOAD) {
                    AbstractInsnNode n1 = nextReal(vi);
                    AbstractInsnNode n2 = nextReal(n1);
                    Integer idx = ZkmLongKeyEngine.getIntConst(n1);
                    if (idx != null && n2 != null && n2.getOpcode() == Opcodes.AALOAD) {
                        nxt = n2.getNext();
                        clinit.instructions.insertBefore(vi, new LdcInsnNode(strs.get(idx)));
                        clinit.instructions.remove(vi); clinit.instructions.remove(n1); clinit.instructions.remove(n2);
                        count++;
                    }
                }
            }
            c = nxt;
        }
        return count;
    }

    static boolean canInlineStaticStringArray(ClassNode cn, String fieldName, int arrLen) {
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode c : m.instructions) {
                if (c instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(fieldName) && fi.desc.equals("[Ljava/lang/String;")) {
                    AbstractInsnNode n1 = nextReal(fi);
                    AbstractInsnNode n2 = nextReal(n1);
                    Integer idx = (n1 != null) ? ZkmLongKeyEngine.getIntConst(n1) : null;
                    if (idx == null || idx < 0 || idx >= arrLen || n2 == null || n2.getOpcode() != Opcodes.AALOAD) return false;
                }
            }
        }
        return true;
    }

    static int inlineStaticStringArray(ClassNode cn, String fieldName, List<String> strs) {
        int count = 0;
        for (MethodNode m : cn.methods) {
            AbstractInsnNode c = m.instructions.getFirst();
            while (c != null) {
                AbstractInsnNode nxt = c.getNext();
                if (c instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(fieldName) && fi.desc.equals("[Ljava/lang/String;")) {
                    AbstractInsnNode n1 = nextReal(fi);
                    AbstractInsnNode n2 = nextReal(n1);
                    Integer idx = ZkmLongKeyEngine.getIntConst(n1);
                    if (idx != null && n2 != null && n2.getOpcode() == Opcodes.AALOAD) {
                        nxt = n2.getNext();
                        m.instructions.insertBefore(fi, new LdcInsnNode(strs.get(idx)));
                        m.instructions.remove(fi); m.instructions.remove(n1); m.instructions.remove(n2);
                        count++;
                    }
                }
                c = nxt;
            }
        }
        return count;
    }

    static int inlineStaticStringField(ClassNode cn, String fieldName, String val) {
        int count = 0;
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode c : m.instructions.toArray()) {
                if (c instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(fieldName) && fi.desc.equals("Ljava/lang/String;")) {
                    m.instructions.set(fi, new LdcInsnNode(val));
                    count++;
                }
            }
        }
        return count;
    }

    static void cleanupUnusedZkmArtifacts(
            ClassNode cn, MethodNode clinit, ZkmDeobfuscator.ClassDesInfo des, LocalIndyDecoder localIndy,
            Set<MethodNode> zkmHelpers, Set<MethodNode> fakeCatchHelpers,
            ZkmDeobfuscator.SolveResult res, Stats st) {

        String zkmIface = res.cfg.zkmIface;

        // 1. Remove unused fake catch helpers
        for (MethodNode fh : fakeCatchHelpers) {
            if (!isMethodReferencedInClass(cn, fh.name, fh.desc, Set.of(fh))) {
                cn.methods.remove(fh);
                st.fakeHelpersRemoved++;
            }
        }

        // 2. Iteratively remove unused ZKM helpers (BSMs, a(IJ)String/I/J, a([B)String, LocalIndy helpers)
        for (int pass = 0; pass < 4; pass++) {
            boolean removedAny = false;
            Iterator<MethodNode> it = zkmHelpers.iterator();
            while (it.hasNext()) {
                MethodNode zh = it.next();
                if (!cn.methods.contains(zh)) { it.remove(); continue; }
                // Only remove if nothing outside remaining zkmHelpers references zh (and for BSMs, no indy uses it!)
                if (!isMethodReferencedInClass(cn, zh.name, zh.desc, Set.of(zh))) {
                    cn.methods.remove(zh);
                    it.remove();
                    st.zkmHelpersRemoved++;
                    removedAny = true;
                }
            }
            if (!removedAny) break;
        }
        // Final pass: if NO indys/calls to any zkmHelper remain from non-helper methods, drop the whole clique!
        boolean anyExternalRef = false;
        for (MethodNode zh : zkmHelpers) {
            if (cn.methods.contains(zh) && isMethodReferencedInClass(cn, zh.name, zh.desc, zkmHelpers)) {
                anyExternalRef = true;
                break;
            }
        }
        if (!anyExternalRef) {
            for (MethodNode zh : zkmHelpers) {
                if (cn.methods.remove(zh)) st.zkmHelpersRemoved++;
            }
        }

        // 3. Remove unused ZKM classKeyField & replace remaining ZKM LongKey calls with solved constants
        if (clinit != null) {
            String keyField = (des != null) ? des.keyFieldName : null;
            if (keyField != null && !isFieldReadInClass(cn, keyField, "J")) {
                if (removeZkmLongKeyInit(clinit, cn.name, keyField, zkmIface)) {
                    cn.fields.remove(findField(cn, keyField, "J"));
                    st.zkmKeyFieldsRemoved++;
                }
            } else if (keyField == null) {
                removeDirectZkmLongKeyInit(clinit, zkmIface);
            }
            for (MethodNode m : cn.methods) {
                Long solved = res.solvedKeys.get(cn.name + "." + m.name + m.desc);
                if (solved != null) replaceZkmLongKeyCallWithConst(m, zkmIface, solved);
            }
        }

        // 4. Remove unreferenced private (or interface static) ZKM cache fields:
        //    [String, Map, [J (numArrayFields), [Integer, [Long, LocalIndy Object[] & String[]
        boolean isIface = (cn.access & Opcodes.ACC_INTERFACE) != 0;
        Iterator<FieldNode> fit = cn.fields.iterator();
        while (fit.hasNext()) {
            FieldNode fn = fit.next();
            boolean isStatic = (fn.access & Opcodes.ACC_STATIC) != 0;
            boolean isPrivOrIface = (fn.access & Opcodes.ACC_PRIVATE) != 0 || isIface;
            if (!isStatic || !isPrivOrIface) continue;

            boolean isZkmField = false;
            if (localIndy != null && ((fn.name.equals(localIndy.objArrayField) && fn.desc.equals("[Ljava/lang/Object;"))
                    || (fn.name.equals(localIndy.strArrayField) && fn.desc.equals("[Ljava/lang/String;")))) {
                isZkmField = true;
            } else if (des != null && (des.hasAij || !des.numArrayFields.isEmpty())) {
                if (fn.desc.equals("[Ljava/lang/String;") || fn.desc.equals("Ljava/util/Map;")
                        || fn.desc.equals("[Ljava/lang/Integer;") || fn.desc.equals("[Ljava/lang/Long;")
                        || (fn.desc.equals("[J") && des.numArrayFields.contains(fn.name))) {
                    isZkmField = true;
                }
            }
            if (isZkmField && !isFieldReferencedAnywhereInClass(cn, fn.name, fn.desc)) {
                fit.remove();
            }
        }

        // 5. Remove trivial `<clinit>` (`RETURN` only) — NEVER remove `$jnicClinit` because `<clinit>` invokes it!
        if (clinit != null && clinit.name.equals("<clinit>")) {
            List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(clinit.instructions);
            if (ri.size() == 1 && ri.get(0).getOpcode() == Opcodes.RETURN) {
                cn.methods.remove(clinit);
            }
        }
    }

    static boolean replaceZkmLongKeyCallWithConst(MethodNode m, String ifaceOwner, long solvedVal) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(m.instructions);
        for (int j = 0; j < ri.size(); j++) {
            if (ri.get(j) instanceof MethodInsnNode mi && mi.owner.equals(ifaceOwner) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                int start = -1;
                for (int i = Math.max(0, j - 12); i < j; i++) {
                    if (ri.get(i) instanceof LdcInsnNode l1 && l1.cst instanceof Long
                            && i + 1 < j && ri.get(i + 1) instanceof LdcInsnNode l2 && l2.cst instanceof Long) {
                        start = i; break;
                    }
                }
                if (start >= 0) {
                    if (start >= 5 && ri.get(start - 1).getOpcode() == Opcodes.ASTORE
                            && ri.get(start - 2) instanceof MethodInsnNode lm && lm.name.equals("lookupClass")
                            && ri.get(start - 3).getOpcode() == Opcodes.ALOAD
                            && ri.get(start - 4).getOpcode() == Opcodes.ASTORE
                            && ri.get(start - 5) instanceof MethodInsnNode lm0 && lm0.name.equals("lookup")) {
                        start -= 5;
                    }
                    m.instructions.insertBefore(ri.get(start), new LdcInsnNode(solvedVal));
                    for (int k = start; k <= j; k++) m.instructions.remove(ri.get(k));
                    return true;
                }
            }
        }
        return false;
    }

    static boolean removeZkmLongKeyInit(MethodNode clinit, String owner, String keyField, String zkmIface) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(clinit.instructions);
        for (int i = 0; i < ri.size() - 6; i++) {
            if (ri.get(i) instanceof LdcInsnNode l1 && l1.cst instanceof Long
                    && ri.get(i + 1) instanceof LdcInsnNode l2 && l2.cst instanceof Long) {
                for (int j = i + 2; j < Math.min(i + 8, ri.size() - 1); j++) {
                    if (ri.get(j) instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                        if (ri.get(j + 1) instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                                && fi.owner.equals(owner) && fi.name.equals(keyField)) {
                            for (int k = i; k <= j + 1; k++) clinit.instructions.remove(ri.get(k));
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    static void removeDirectZkmLongKeyInit(MethodNode clinit, String zkmIface) {
        List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(clinit.instructions);
        for (int i = 0; i < ri.size() - 5; i++) {
            if (ri.get(i) instanceof LdcInsnNode l1 && l1.cst instanceof Long
                    && ri.get(i + 1) instanceof LdcInsnNode l2 && l2.cst instanceof Long) {
                for (int j = i + 2; j < Math.min(i + 8, ri.size() - 1); j++) {
                    if (ri.get(j) instanceof MethodInsnNode mi && mi.owner.equals(zkmIface) && mi.name.equals("a") && mi.desc.equals("(J)J")) {
                        if (ri.get(j + 1).getOpcode() == Opcodes.POP2) {
                            for (int k = i; k <= j + 1; k++) clinit.instructions.remove(ri.get(k));
                            return;
                        }
                        if (j + 3 < ri.size()
                                && ri.get(j + 1) instanceof LdcInsnNode lx && lx.cst instanceof Long
                                && ri.get(j + 2).getOpcode() == Opcodes.LXOR
                                && ri.get(j + 3) instanceof VarInsnNode vi && vi.getOpcode() == Opcodes.LSTORE) {
                            int slot = vi.var;
                            boolean read = false;
                            for (AbstractInsnNode ins : clinit.instructions) {
                                if (ins instanceof VarInsnNode lv && lv.getOpcode() == Opcodes.LLOAD && lv.var == slot) {
                                    read = true; break;
                                }
                            }
                            if (!read) {
                                for (int k = i; k <= j + 3; k++) clinit.instructions.remove(ri.get(k));
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    static boolean hasRemainingKindRefs(ClassNode cn, ZkmDeobfuscator.ClassDesInfo des,
            ZkmDeobfuscator.BsmKind targetKind, Set<MethodNode> skip) {
        for (MethodNode m : cn.methods) {
            if (skip.contains(m)) continue;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name) && des != null) {
                    if (des.bsmKinds.get(indy.bsm.getName() + indy.bsm.getDesc()) == targetKind) return true;
                }
                if (ins instanceof MethodInsnNode mi && mi.owner.equals(cn.name)) {
                    if (targetKind == ZkmDeobfuscator.BsmKind.STRING && mi.desc.equals("(IJ)Ljava/lang/String;")) return true;
                    if (targetKind == ZkmDeobfuscator.BsmKind.INT && mi.desc.equals("(IJ)I")) return true;
                    if (targetKind == ZkmDeobfuscator.BsmKind.LONG && mi.desc.equals("(IJ)J")) return true;
                }
            }
        }
        return false;
    }

    static boolean isMethodReferencedInClass(ClassNode cn, String name, String desc, Set<MethodNode> skip) {
        for (MethodNode m : cn.methods) {
            if (skip.contains(m)) continue;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof MethodInsnNode mi && mi.owner.equals(cn.name) && mi.name.equals(name) && mi.desc.equals(desc)) return true;
                if (ins instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().equals(cn.name)
                        && indy.bsm.getName().equals(name) && indy.bsm.getDesc().equals(desc)) return true;
            }
        }
        return false;
    }

    static boolean isFieldReadInClass(ClassNode cn, String name, String desc) {
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.GETSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(name) && fi.desc.equals(desc)) return true;
            }
        }
        return false;
    }

    static boolean isFieldReferencedAnywhereInClass(ClassNode cn, String name, String desc) {
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.owner.equals(cn.name) && fi.name.equals(name) && fi.desc.equals(desc)) return true;
            }
        }
        return false;
    }

    static int countFieldWrites(ClassNode cn, String name, MethodNode exclude) {
        int c = 0;
        for (MethodNode m : cn.methods) {
            if (m == exclude) continue;
            for (AbstractInsnNode ins : m.instructions) {
                if (ins instanceof FieldInsnNode fi && fi.getOpcode() == Opcodes.PUTSTATIC
                        && fi.owner.equals(cn.name) && fi.name.equals(name)) c++;
            }
        }
        return c;
    }

    static FieldNode findField(ClassNode cn, String name, String desc) {
        for (FieldNode f : cn.fields) if (f.name.equals(name) && f.desc.equals(desc)) return f;
        return null;
    }

    static void removeInsnRange(InsnList list, AbstractInsnNode fromInclusive, AbstractInsnNode toExclusive) {
        AbstractInsnNode c = fromInclusive;
        while (c != null && c != toExclusive) {
            AbstractInsnNode nxt = c.getNext();
            list.remove(c);
            c = nxt;
        }
    }

    static AbstractInsnNode nextReal(AbstractInsnNode n) {
        if (n == null) return null;
        AbstractInsnNode c = n.getNext();
        while (c != null && c.getOpcode() < 0) c = c.getNext();
        return c;
    }

    static AbstractInsnNode prevReal(AbstractInsnNode n) {
        if (n == null) return null;
        AbstractInsnNode c = n.getPrevious();
        while (c != null && c.getOpcode() < 0) c = c.getPrevious();
        return c;
    }

    static void sanitizeMethodMeta(ClassNode cn) {
        for (MethodNode m : cn.methods) {
            if (m.instructions.size() == 0) continue;
            Set<LabelNode> validLabels = new HashSet<>();
            for (AbstractInsnNode ins : m.instructions.toArray()) {
                if (ins instanceof FrameNode) m.instructions.remove(ins);
                else if (ins instanceof LabelNode ln) validLabels.add(ln);
            }
            if (m.localVariables != null) {
                m.localVariables.removeIf(lv -> !validLabels.contains(lv.start) || !validLabels.contains(lv.end));
            }
            if (m.tryCatchBlocks != null) {
                m.tryCatchBlocks.removeIf(t -> !validLabels.contains(t.start) || !validLabels.contains(t.end) || !validLabels.contains(t.handler));
            }
        }
    }

    static String escapeStr(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 0x20 || c == 0x7F) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        return sb.toString();
    }
}
