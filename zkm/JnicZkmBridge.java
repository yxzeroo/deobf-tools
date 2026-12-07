import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;

/**
 * Unified JNIC <-> ZKM bridge CLI (generic, auto-detects ZKM LongKey runtime in any JAR).
 *
 * Subcommands:
 *   decode-jnic-zkm    <decryptedJar> <jnicKeyTsv|-> <liveKeyTsv|-> <blobsJson> <outJson>
 *   export-hybrid-indy <decryptedJar> <deobfJar> <jnicKeyTsv|-> <liveKeyTsv|-> <outJson>
 *   export-call-keys   <decJar> <deobfJar> <jnicKeyTsv|-> <liveKeyTsv|-> <outJson>
 *   export-param-keys  <inJar> <extraSites|-> <liveKeys|-> <libsJar|-> <outJson> [prefixesCsv|-]
 *   export-hybrid-des  <inJar> <outJson> [extraSites|-> [prefixesCsv|-]]
 */
public class JnicZkmBridge {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            printUsage();
            System.exit(1);
        }
        String cmd = args[0];
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        switch (cmd) {
            case "decode-jnic-zkm" -> decodeAllJnicZkm(rest);
            case "export-hybrid-indy" -> exportHybridLocalIndy(rest);
            case "export-call-keys" -> exportJnicCallKeys(rest);
            case "export-param-keys" -> exportJnicParamKeys(rest);
            case "export-hybrid-des" -> exportHybridDes(rest);
            default -> {
                System.err.println("Unknown subcommand: " + cmd);
                printUsage();
                System.exit(1);
            }
        }
    }

    private static void printUsage() {
        System.err.println("Usage: JnicZkmBridge <subcommand> [args...]");
        System.err.println("  decode-jnic-zkm     <decryptedJar> <jnicKeyTsv|-> <liveKeyTsv|-> <blobsJson> <outJson>");
        System.err.println("  export-hybrid-indy  <decryptedJar> <deobfJar> <jnicKeyTsv|-> <liveKeyTsv|-> <outJson>");
        System.err.println("  export-call-keys    <decJar> <deobfJar> <jnicKeyTsv|-> <liveKeyTsv|-> <outJson>");
        System.err.println("  export-param-keys   <inJar> <extraSites|-> <liveKeys|-> <libsJar|-> <outJson> [prefixesCsv|-]");
        System.err.println("  export-hybrid-des   <inJar> <outJson> [extraSites|-> [prefixesCsv|-]]");
    }

    // -------------------------------------------------------------------------
    // Shared helpers
    // -------------------------------------------------------------------------
    private static Map<String, ClassNode> loadJar(String path) throws Exception {
        Map<String, ClassNode> m = new LinkedHashMap<>();
        try (ZipFile zf = new ZipFile(path)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);
                m.put(cn.name, cn);
            }
        }
        return m;
    }

    private static ZkmDeobfuscator.Config autoDetect(String jarPath, String extraSites, String liveKeys, String libsJar, String prefixesCsv) throws Exception {
        return ZkmRewriter.autoDetectConfig(jarPath, extraSites, liveKeys, libsJar, prefixesCsv);
    }

    private static Map<String, Long> solveJarKeys(Map<String, ClassNode> allClasses, ZkmDeobfuscator.Config cfg, String jnicKeyTsv, String liveKeyTsv) throws Exception {
        Map<String, Long> solvedKeys = new HashMap<>();
        if (cfg.zkmNode != null && cfg.zkmTable != null
                && allClasses.containsKey(cfg.zkmNode) && allClasses.containsKey(cfg.zkmTable)) {
            ZkmLongKeyEngine eng = new ZkmLongKeyEngine(allClasses.get(cfg.zkmNode), allClasses.get(cfg.zkmTable));
            List<ZkmLongKeyEngine.CallSite> sites = new ArrayList<>();
            for (ClassNode cn : allClasses.values()) {
                if (cfg.zkmRuntime.contains(cn.name)) continue;
                for (MethodNode m : cn.methods) {
                    long[] ks = ZkmLongKeyEngine.findLongKeyCall(m, cfg.zkmNode);
                    if (ks != null) {
                        String tag = m.name.equals("$jnicClinit") ? "<clinit>()V" : (m.name + m.desc);
                        sites.add(new ZkmLongKeyEngine.CallSite(cn.name + "." + tag, ks[0], ks[1], ks[2]));
                    }
                }
            }
            if (jnicKeyTsv != null && !jnicKeyTsv.equals("-") && new File(jnicKeyTsv).exists()) {
                for (String line : Files.readAllLines(Path.of(jnicKeyTsv), StandardCharsets.UTF_8)) {
                    String[] p = line.trim().split("\t");
                    if (p.length == 4) {
                        sites.add(new ZkmLongKeyEngine.CallSite(p[0], Long.parseLong(p[1]), Long.parseLong(p[2]), Long.parseLong(p[3])));
                    }
                }
            }
            solvedKeys = eng.solveAll(sites);
        }
        if (liveKeyTsv != null && !liveKeyTsv.equals("-") && new File(liveKeyTsv).exists()) {
            for (String line : Files.readAllLines(Path.of(liveKeyTsv), StandardCharsets.UTF_8)) {
                String[] p = line.trim().split("\t");
                if (p.length >= 2) {
                    try { solvedKeys.putIfAbsent(p[0] + ".<clinit>()V", Long.parseLong(p[1])); } catch (Exception ignored) {}
                }
            }
        }
        return solvedKeys;
    }

    private static String jstr(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 32 || c > 126) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    private static Long extractConst(AbstractInsnNode ins) {
        if (ins instanceof LdcInsnNode l) {
            if (l.cst instanceof Long v) return v;
            if (l.cst instanceof Integer v) return (long) v;
        }
        if (ins.getOpcode() == Opcodes.LCONST_0) return 0L;
        if (ins.getOpcode() == Opcodes.LCONST_1) return 1L;
        Integer iv = ZkmLongKeyEngine.getIntConst(ins);
        return iv != null ? (long) iv : null;
    }

    // -------------------------------------------------------------------------
    // 1. decode-jnic-zkm (formerly DecodeAllJnicZkm)
    // -------------------------------------------------------------------------
    public static void decodeAllJnicZkm(String[] args) throws Exception {
        String decryptedJar = args[0];
        String jnicKeyTsv   = args[1];
        String liveKeyTsv   = args[2];
        String blobsJson    = args[3];
        String outJson      = args[4];

        Map<String, ClassNode> allClasses = loadJar(decryptedJar);
        ZkmDeobfuscator.Config cfg = autoDetect(decryptedJar, jnicKeyTsv, liveKeyTsv, null, null);
        Map<String, Long> solvedKeys = solveJarKeys(allClasses, cfg, jnicKeyTsv, liveKeyTsv);
        System.out.println("Solved ZKM long keys: " + solvedKeys.size());

        String rawJson = Files.readString(Path.of(blobsJson), StandardCharsets.UTF_8);
        Map<String, List<Long>> nativeImms = new LinkedHashMap<>();
        Map<String, List<byte[]>> nativeBlobs = new LinkedHashMap<>();
        parseBlobsJson(rawJson, nativeImms, nativeBlobs);
        System.out.println("Loaded native clinit blobs for " + nativeBlobs.size() + " classes");

        Map<String, Object> result = new LinkedHashMap<>();
        int clsDecrypted = 0, blobsOk = 0, blobsTotal = 0, stringsTotal = 0, indyRawTotal = 0;

        for (Map.Entry<String, List<byte[]>> e : nativeBlobs.entrySet()) {
            String cls = e.getKey();
            List<byte[]> blobs = e.getValue();
            if (blobs.isEmpty()) continue;
            Long ck = solvedKeys.get(cls + ".<clinit>()V");
            List<Long> imms = nativeImms.getOrDefault(cls, List.of());
            Set<Long> candKeys = new LinkedHashSet<>();
            if (ck != null) {
                candKeys.add(ck);
                for (long im : imms) candKeys.add(ck ^ im);
            }
            for (long im : imms) candKeys.add(im);

            List<String> decStrings = new ArrayList<>();
            List<String> decIndyRaw = new ArrayList<>();
            int clsBlobsOk = 0;

            for (byte[] blob : blobs) {
                blobsTotal++;
                List<String> chunks = tryDecryptBlob(blob, candKeys);
                if (chunks != null && !chunks.isEmpty()) {
                    clsBlobsOk++;
                    blobsOk++;
                    if (isMostlyPrintable(chunks)) {
                        decStrings.addAll(chunks);
                        stringsTotal += chunks.size();
                    } else {
                        decIndyRaw.addAll(chunks);
                        indyRawTotal += chunks.size();
                    }
                }
            }
            if (clsBlobsOk > 0) clsDecrypted++;
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("classKey", ck);
            entry.put("blobsOk", clsBlobsOk);
            entry.put("blobsTotal", blobs.size());
            entry.put("strings", decStrings);
            entry.put("indyRawCount", decIndyRaw.size());
            result.put(cls, entry);
        }

        int hybridCls = 0, hybridStrings = 0;
        for (ClassNode cn : allClasses.values()) {
            boolean isJnic = cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader"));
            if (!isJnic) continue;
            MethodNode cl = cn.methods.stream().filter(m -> m.name.equals("$jnicClinit") && (m.access & Opcodes.ACC_NATIVE) == 0).findFirst().orElse(null);
            if (cl == null) continue;
            Long ck = solvedKeys.get(cn.name + ".<clinit>()V");
            if (ck == null) continue;
            List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(cl.instructions);
            Long xorMask = null;
            for (int i = 0; i < ri.size(); i++) {
                if (ri.get(i).getOpcode() == Opcodes.LXOR && i > 0
                        && ri.get(i - 1) instanceof LdcInsnNode l && l.cst instanceof Long lv) {
                    xorMask = lv; break;
                }
            }
            long desKey = (xorMask != null) ? (ck ^ xorMask) : ck;
            List<String> strs = new ArrayList<>();
            try {
                for (AbstractInsnNode ins : ri) {
                    if (ins instanceof LdcInsnNode l && l.cst instanceof String s && s.length() >= 8) {
                        if (s.equals("DES/CBC/PKCS5Padding") || s.equals("DES/CBC/NoPadding") || s.equals("ISO-8859-1")) continue;
                        byte[] iso = s.getBytes(StandardCharsets.ISO_8859_1);
                        if (new String(iso, StandardCharsets.ISO_8859_1).equals(s)) {
                            List<String> dec = tryDecryptBlob(iso, Set.of(desKey, ck));
                            if (dec != null && isMostlyPrintable(dec)) strs.addAll(dec);
                        }
                    }
                }
            } catch (Exception ignored) {}
            hybridCls++;
            hybridStrings += strs.size();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("hybrid", true);
            entry.put("classKey", ck);
            entry.put("strings", strs);
            result.put(cn.name, entry);
        }

        System.out.printf("Native $jnicClinit decoded: classes=%d, blobsOk=%d/%d, strings=%d, indyRawChunks=%d%n",
                clsDecrypted, blobsOk, blobsTotal, stringsTotal, indyRawTotal);
        System.out.printf("Hybrid $jnicClinit decoded: classes=%d, strings=%d%n", hybridCls, hybridStrings);

        StringBuilder sb = new StringBuilder("{\n");
        int idx = 0;
        for (Map.Entry<String, Object> e : result.entrySet()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) e.getValue();
            if (idx++ > 0) sb.append(",\n");
            sb.append("  ").append(jstr(e.getKey())).append(": {\n");
            sb.append("    \"classKey\": ").append(m.get("classKey") == null ? "null" : ("\"" + m.get("classKey") + "\"")).append(",\n");
            @SuppressWarnings("unchecked")
            List<String> strs = (List<String>) m.get("strings");
            sb.append("    \"strings\": [");
            for (int i = 0; i < strs.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(jstr(strs.get(i)));
            }
            sb.append("]\n  }");
        }
        sb.append("\n}\n");
        Files.writeString(Path.of(outJson), sb.toString(), StandardCharsets.UTF_8);
        System.out.println("Wrote " + outJson);
    }

    private static List<String> tryDecryptBlob(byte[] blob, Set<Long> candKeys) {
        List<List<byte[]>> chunkings = new ArrayList<>();
        if (blob.length % 8 == 0 && blob.length <= 256) {
            chunkings.add(List.of(blob));
        }
        for (int firstLen = 8; firstLen <= Math.min(248, blob.length); firstLen += 8) {
            List<byte[]> parts = new ArrayList<>();
            int pos = 0;
            int clen = firstLen;
            boolean ok = true;
            while (true) {
                if (pos + clen > blob.length || clen <= 0 || clen % 8 != 0) { ok = false; break; }
                parts.add(Arrays.copyOfRange(blob, pos, pos + clen));
                pos += clen;
                if (pos == blob.length) break;
                clen = blob[pos++] & 0xFF;
            }
            if (ok && !parts.isEmpty()) chunkings.add(parts);
        }
        if (blob.length >= 9) {
            List<byte[]> parts = new ArrayList<>();
            int pos = 0;
            boolean ok = true;
            while (pos < blob.length) {
                int clen = blob[pos++] & 0xFF;
                if (clen <= 0 || clen % 8 != 0 || pos + clen > blob.length) { ok = false; break; }
                parts.add(Arrays.copyOfRange(blob, pos, pos + clen));
                pos += clen;
            }
            if (ok && !parts.isEmpty()) chunkings.add(parts);
        }

        for (List<byte[]> parts : chunkings) {
            for (long key : candKeys) {
                List<String> out = new ArrayList<>(parts.size());
                boolean allOk = true;
                for (byte[] ct : parts) {
                    try {
                        out.add(ZkmDesHelper.decryptBytes(ct, key));
                    } catch (Exception ex) {
                        allOk = false;
                        break;
                    }
                }
                if (allOk && isReasonableDecryption(out)) return out;
            }
        }
        return null;
    }

    private static boolean isReasonableDecryption(List<String> strs) {
        if (strs.isEmpty()) return false;
        if (strs.size() >= 2) return true;
        return isMostlyPrintable(strs);
    }

    private static boolean isMostlyPrintable(List<String> strs) {
        int good = 0, tot = 0;
        for (String s : strs) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                tot++;
                if ((c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t' || c == '\u00a7' || (c >= 0xC0 && c <= 0xFF)) good++;
            }
        }
        return tot > 0 && (good * 100 / tot) >= 75;
    }

    private static void parseBlobsJson(String raw, Map<String, List<Long>> immsOut, Map<String, List<byte[]>> blobsOut) {
        Pattern clsPat = Pattern.compile("\"([^\"]+)\":\\s*\\{\\s*\"imms\":\\s*\\[([^\\]]*)\\],\\s*\"blobs\":\\s*\\[(.*?)\\]\\s*\\}", Pattern.DOTALL);
        Pattern hexPat = Pattern.compile("\"hex\":\\s*\"([0-9a-fA-F]+)\"");
        Matcher m = clsPat.matcher(raw);
        while (m.find()) {
            String cls = m.group(1);
            List<Long> imms = new ArrayList<>();
            for (String tok : m.group(2).split(",")) {
                tok = tok.trim();
                if (!tok.isEmpty()) imms.add(Long.parseLong(tok));
            }
            List<byte[]> blobs = new ArrayList<>();
            Matcher hm = hexPat.matcher(m.group(3));
            while (hm.find()) {
                String h = hm.group(1);
                byte[] b = new byte[h.length() / 2];
                for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
                blobs.add(b);
            }
            immsOut.put(cls, imms);
            blobsOut.put(cls, blobs);
        }
    }

    // -------------------------------------------------------------------------
    // 2. export-hybrid-indy (formerly ExportHybridLocalIndy)
    // -------------------------------------------------------------------------
    public static void exportHybridLocalIndy(String[] args) throws Exception {
        String decryptedJar = args[0];
        String jnicKeyTsv   = args[2];
        String liveKeyTsv   = args[3];
        String outJson      = args[4];

        Map<String, ClassNode> origClasses = loadJar(decryptedJar);
        ZkmDeobfuscator.Config cfg = autoDetect(decryptedJar, jnicKeyTsv, liveKeyTsv, null, null);
        Map<String, Long> solvedKeys = solveJarKeys(origClasses, cfg, jnicKeyTsv, liveKeyTsv);

        Set<String> jnicClasses = new TreeSet<>();
        Map<String, LocalIndyDecoder> hybridDecs = new LinkedHashMap<>();
        for (ClassNode cn : origClasses.values()) {
            if (cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader") || (m.access & Opcodes.ACC_NATIVE) != 0)) {
                jnicClasses.add(cn.name);
                LocalIndyDecoder dec = LocalIndyDecoder.tryParse(cn);
                if (dec != null) hybridDecs.put(cn.name, dec);
            }
        }
        System.out.println("JNIC classes: " + jnicClasses.size() + ", hybrid LocalIndyDecoders: " + hybridDecs.size());

        StringBuilder sb = new StringBuilder("{\n  \"classKeys\": {\n");
        int i = 0;
        for (String c : jnicClasses) {
            Long k = solvedKeys.get(c + ".<clinit>()V");
            if (k == null) continue;
            if (i++ > 0) sb.append(",\n");
            sb.append("    ").append(jstr(c)).append(": \"").append(k).append("\"");
        }
        sb.append("\n  },\n  \"hybridLocalIndy\": {\n");
        i = 0;
        for (Map.Entry<String, LocalIndyDecoder> e : hybridDecs.entrySet()) {
            LocalIndyDecoder d = e.getValue();
            if (i++ > 0) sb.append(",\n");
            sb.append("    ").append(jstr(e.getKey())).append(": {\n");
            sb.append("      \"tags\": [").append(d.tagGetField).append(",").append(d.tagPutField).append(",")
              .append(d.tagGetStatic).append(",").append(d.tagPutStatic).append(",")
              .append(d.tagVirtual).append(",").append(d.tagStatic).append(",").append(d.tagSpecial).append(",").append(d.elseMethodOp).append("],\n");
            sb.append("      \"shiftTable\": [");
            for (int k = 0; k < 64; k++) { if (k > 0) sb.append(","); sb.append(d.shiftTable[k]); }
            sb.append("],\n      \"rawA\": {");
            int j = 0;
            for (int k = 0; k < d.rawA.length; k++) {
                if (d.rawA[k] == null) continue;
                if (j++ > 0) sb.append(", ");
                sb.append("\"").append(k).append("\": ").append(jstr(d.rawA[k]));
            }
            sb.append("},\n      \"directClassA\": {");
            j = 0;
            for (int k = 0; k < d.directClassA.length; k++) {
                if (d.directClassA[k] == null) continue;
                if (j++ > 0) sb.append(", ");
                sb.append("\"").append(k).append("\": ").append(jstr(d.directClassA[k]));
            }
            sb.append("}\n    }");
        }
        sb.append("\n  }\n}\n");
        Files.writeString(Path.of(outJson), sb.toString(), StandardCharsets.UTF_8);
        System.out.println("Wrote " + outJson + " (" + i + " hybrid LocalIndy tables, " + solvedKeys.size() + " total solved keys)");
    }

    // -------------------------------------------------------------------------
    // 3. export-call-keys (formerly ExportJnicCallKeys)
    // -------------------------------------------------------------------------
    public static void exportJnicCallKeys(String[] args) throws Exception {
        String decJar     = args[0];
        String deobfJar   = args[1];
        String jnicKeyTsv = args[2];
        String liveKeyTsv = args[3];
        String outJson    = args[4];

        Map<String, ClassNode> decClasses = loadJar(decJar);
        Map<String, ClassNode> deobfClasses = loadJar(deobfJar);

        Set<String> jnicClasses = new TreeSet<>();
        for (ClassNode cn : decClasses.values()) {
            if (cn.methods.stream().anyMatch(m -> m.name.equals("$jnicLoader"))) {
                jnicClasses.add(cn.name);
            }
        }

        Map<String, Set<String>> superToJnicSubs = new HashMap<>();
        for (String jc : jnicClasses) {
            Deque<String> q = new ArrayDeque<>();
            Set<String> vis = new HashSet<>();
            q.add(jc);
            while (!q.isEmpty()) {
                String cur = q.poll();
                if (!vis.add(cur)) continue;
                superToJnicSubs.computeIfAbsent(cur, k -> new LinkedHashSet<>()).add(jc);
                ClassNode cn = decClasses.get(cur);
                if (cn != null) {
                    if (cn.superName != null) q.add(cn.superName);
                    if (cn.interfaces != null) q.addAll(cn.interfaces);
                }
            }
        }

        Map<String, Map<Integer, Set<Long>>> callArgs = new TreeMap<>();
        for (ClassNode cn : deobfClasses.values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                List<AbstractInsnNode> ri = ZkmLongKeyEngine.realInsns(mn.instructions);
                for (int i = 0; i < ri.size(); i++) {
                    if (!(ri.get(i) instanceof MethodInsnNode mi)) continue;
                    Set<String> targets = (mi.getOpcode() == Opcodes.INVOKESTATIC || mi.getOpcode() == Opcodes.INVOKESPECIAL)
                            ? (jnicClasses.contains(mi.owner) ? Set.of(mi.owner) : Set.of())
                            : superToJnicSubs.getOrDefault(mi.owner, Set.of());
                    if (targets.isEmpty()) continue;

                    Type[] ats = Type.getArgumentTypes(mi.desc);
                    boolean hasKeyParam = false;
                    for (Type t : ats) {
                        if (t.getSort() == Type.LONG || t.getSort() == Type.INT || t.getSort() == Type.SHORT || t.getSort() == Type.CHAR) {
                            hasKeyParam = true; break;
                        }
                    }
                    if (!hasKeyParam) continue;

                    int k = i - 1;
                    for (int a = ats.length - 1; a >= 0 && k >= 0; a--) {
                        Long val = extractConst(ri.get(k));
                        if (val != null && (ats[a].getSort() == Type.LONG || ats[a].getSort() == Type.INT || ats[a].getSort() == Type.SHORT || ats[a].getSort() == Type.CHAR)) {
                            for (String tgt : targets) {
                                ClassNode tcn = decClasses.get(tgt);
                                if (tcn != null && tcn.methods.stream().anyMatch(m -> m.name.equals(mi.name) && m.desc.equals(mi.desc))) {
                                    callArgs.computeIfAbsent(tgt + "." + mi.name + mi.desc, x -> new TreeMap<>())
                                            .computeIfAbsent(a, x -> new LinkedHashSet<>()).add(val);
                                }
                            }
                            k--;
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        ZkmDeobfuscator.Config cfg = autoDetect(decJar, jnicKeyTsv, liveKeyTsv, null, null);
        Map<String, Long> solvedKeys = solveJarKeys(decClasses, cfg, jnicKeyTsv, liveKeyTsv);

        StringBuilder sb = new StringBuilder("{\n  \"callArgs\": {\n");
        int ci = 0;
        for (Map.Entry<String, Map<Integer, Set<Long>>> e : callArgs.entrySet()) {
            if (ci++ > 0) sb.append(",\n");
            sb.append("    ").append(jstr(e.getKey())).append(": {");
            int ai = 0;
            for (Map.Entry<Integer, Set<Long>> ae : e.getValue().entrySet()) {
                if (ai++ > 0) sb.append(", ");
                sb.append("\"").append(ae.getKey()).append("\": [");
                int vi = 0;
                for (Long v : ae.getValue()) {
                    if (vi++ > 0) sb.append(", ");
                    sb.append("\"").append(v).append("\"");
                }
                sb.append("]");
            }
            sb.append("}");
        }
        sb.append("\n  },\n  \"hybridDes\": {\n");
        int hi = 0;
        for (String jc : jnicClasses) {
            ClassNode cn = decClasses.get(jc);
            MethodNode cl = cn.methods.stream()
                    .filter(m -> (m.name.equals("$jnicClinit") || m.name.equals("<clinit>")) && m.desc.equals("()V") && (m.access & Opcodes.ACC_NATIVE) == 0 && m.instructions.size() > 0)
                    .findFirst().orElse(null);
            if (cl == null) continue;
            Long ck = solvedKeys.get(jc + ".<clinit>()V");
            if (ck == null) continue;
            long clXor = cfg.zkmNode != null ? ZkmDeobfuscator.findClinitXorSafe(cl, cfg.zkmNode) : 0L;
            long desKey = ck ^ clXor;
            List<String> strs = List.of();
            Integer strSlotXor = null;
            if (ZkmDeobfuscator.containsLdc(cl, "DES/CBC/PKCS5Padding")) {
                try { strs = ZkmDeobfuscator.extractAllClinitDesStrings(cl, desKey); } catch (Exception ignored) {}
                MethodNode aij = cn.methods.stream()
                        .filter(m -> m.desc.equals("(IJ)Ljava/lang/String;") && (m.access & Opcodes.ACC_STATIC) != 0 && m.instructions.size() > 0)
                        .findFirst().orElse(null);
                if (aij != null) { try { strSlotXor = ZkmDeobfuscator.findSlotXor(aij); } catch (Exception ignored) {} }
            }
            Map<String, long[]> numTables = Map.of();
            Integer intSlotXor = null, longSlotXor = null;
            String intField = null, longField = null;
            if (ZkmDeobfuscator.containsLdc(cl, "DES/CBC/NoPadding")) {
                try { numTables = ZkmDeobfuscator.extractClinitNoPaddingLongTables(cl, jc, desKey); } catch (Exception ignored) {}
                for (MethodNode m : cn.methods) {
                    if ((m.access & Opcodes.ACC_STATIC) == 0 || m.instructions.size() == 0) continue;
                    if (m.desc.equals("(IJ)I") && ZkmDeobfuscator.containsLdc(m, "DES/CBC/NoPadding")) {
                        intField = ZkmDeobfuscator.findGetStaticLongArrayField(m, jc);
                        try { intSlotXor = ZkmDeobfuscator.findSlotXor(m); } catch (Exception ignored) {}
                    } else if (m.desc.equals("(IJ)J") && ZkmDeobfuscator.containsLdc(m, "DES/CBC/NoPadding")) {
                        longField = ZkmDeobfuscator.findGetStaticLongArrayField(m, jc);
                        try { longSlotXor = ZkmDeobfuscator.findSlotXor(m); } catch (Exception ignored) {}
                    }
                }
            }
            if (hi++ > 0) sb.append(",\n");
            sb.append("    ").append(jstr(jc)).append(": {\n");
            sb.append("      \"classKey\": \"").append(ck).append("\",\n");
            sb.append("      \"strSlotXor\": ").append(strSlotXor).append(",\n");
            sb.append("      \"strings\": [");
            for (int k = 0; k < strs.size(); k++) { if (k > 0) sb.append(", "); sb.append(jstr(strs.get(k))); }
            sb.append("],\n");
            sb.append("      \"intSlotXor\": ").append(intSlotXor).append(",\n");
            sb.append("      \"intTable\": [");
            long[] it = intField != null ? numTables.get(intField) : null;
            if (it != null) { for (int k = 0; k < it.length; k++) { if (k > 0) sb.append(", "); sb.append("\"").append(it[k]).append("\""); } }
            sb.append("],\n");
            sb.append("      \"longSlotXor\": ").append(longSlotXor).append(",\n");
            sb.append("      \"longTable\": [");
            long[] lt = longField != null ? numTables.get(longField) : null;
            if (lt != null) { for (int k = 0; k < lt.length; k++) { if (k > 0) sb.append(", "); sb.append("\"").append(lt[k]).append("\""); } }
            sb.append("]\n    }");
        }
        sb.append("\n  }\n}\n");
        Files.writeString(Path.of(outJson), sb.toString(), StandardCharsets.UTF_8);
        System.out.println("Exported callArgs for " + callArgs.size() + " JNIC methods and hybridDes for " + hi + " hybrid classes -> " + outJson);
    }

    // -------------------------------------------------------------------------
    // 4. export-param-keys
    // -------------------------------------------------------------------------
    public static void exportJnicParamKeys(String[] args) throws Exception {
        int off = (args.length > 0 && args[0].equals("auto")) ? 1 : 0;
        String inJar = args[off];
        String extraSites = args[off + 1].equals("-") ? null : args[off + 1];
        String liveKeys = args[off + 2].equals("-") ? null : args[off + 2];
        String libsJar = args[off + 3].equals("-") ? null : args[off + 3];
        String outJson = args[off + 4];
        String prefixesCsv = (args.length > off + 5 && !args[off + 5].equals("-")) ? args[off + 5] : null;

        ZkmDeobfuscator.Config cfg = autoDetect(inJar, extraSites, liveKeys, libsJar, prefixesCsv);

        ZkmDeobfuscator.SolveResult res = ZkmDeobfuscator.runAnalysis(inJar, cfg);

        StringBuilder sb = new StringBuilder("{\n  \"paramKeys\": {\n");
        int pi = 0, solvedMethods = 0;
        for (String jc : new TreeSet<>(res.jnicClasses)) {
            ClassNode cn = res.allClasses.get(jc);
            if (cn == null) continue;
            for (MethodNode mn : cn.methods) {
                ZkmDeobfuscator.MethodKey mk = new ZkmDeobfuscator.MethodKey(jc, mn.name, mn.desc);
                ZkmDeobfuscator.ParamState ps = res.paramStates.get(mk);
                if (ps == null || ps.consts.isEmpty()) continue;
                boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
                Type[] ats = Type.getArgumentTypes(mn.desc);
                int slot = isStatic ? 0 : 1;
                Map<Integer, Long> argConsts = new TreeMap<>();
                for (int a = 0; a < ats.length; a++) {
                    if (ps.consts.containsKey(slot) && !ps.tops.contains(slot)) {
                        argConsts.put(a + 1, ps.consts.get(slot));
                    }
                    slot += ats[a].getSize();
                }
                if (argConsts.isEmpty()) continue;
                if (pi++ > 0) sb.append(",\n");
                sb.append("    ").append(jstr(jc + "." + mn.name + mn.desc)).append(": {");
                int ai = 0;
                for (Map.Entry<Integer, Long> e : argConsts.entrySet()) {
                    if (ai++ > 0) sb.append(", ");
                    sb.append("\"arg").append(e.getKey()).append("\": \"").append(e.getValue()).append("\"");
                }
                sb.append("}");
                solvedMethods++;
            }
        }
        sb.append("\n  },\n  \"classKeys\": {\n");
        int ki = 0;
        for (String jc : new TreeSet<>(res.jnicClasses)) {
            Long ck = res.classKeyByClass.get(jc);
            if (ck == null) ck = res.solvedKeys.get(jc + ".<clinit>()V");
            if (ck == null) ck = res.solvedKeys.get(jc + ".$jnicClinit()V");
            if (ck == null) continue;
            if (ki++ > 0) sb.append(",\n");
            sb.append("    ").append(jstr(jc)).append(": \"").append(ck).append("\"");
        }
        sb.append("\n  }\n}\n");
        Files.writeString(Path.of(outJson), sb.toString(), StandardCharsets.UTF_8);
        System.out.println("Exported paramKeys for " + solvedMethods + " JNIC methods across " + res.jnicClasses.size() + " JNIC classes -> " + outJson);
    }

    // -------------------------------------------------------------------------
    // 5. export-hybrid-des
    // -------------------------------------------------------------------------
    public static void exportHybridDes(String[] args) throws Exception {
        String inJar = args[0];
        String outJson = args[1];
        String extraSites = (args.length > 2 && !args[2].equals("-")) ? args[2] : null;
        String prefixesCsv = (args.length > 3 && !args[3].equals("-")) ? args[3] : null;
        ZkmDeobfuscator.Config cfg = autoDetect(inJar, extraSites, null, null, prefixesCsv);
        ZkmDeobfuscator.SolveResult res = ZkmDeobfuscator.runAnalysis(inJar, cfg);

        StringBuilder sb = new StringBuilder("{\n");
        int idx = 0;
        for (String jc : new TreeSet<>(res.jnicClasses)) {
            ClassNode cn = res.allClasses.get(jc);
            if (cn == null) continue;
            Long ck = res.classKeyByClass.get(jc);
            if (ck == null) ck = res.solvedKeys.get(jc + ".$jnicClinit()V");
            if (ck == null) ck = res.solvedKeys.get(jc + ".<clinit>()V");
            List<String> strs = List.of();
            Map<String, long[]> numTables = Map.of();
            MethodNode cl = cn.methods.stream()
                    .filter(m -> (m.name.equals("$jnicClinit") || m.name.equals("<clinit>")) && m.desc.equals("()V") && m.instructions.size() > 0)
                    .findFirst().orElse(null);
            if (cl != null && ck != null) {
                long clXor = cfg.zkmNode != null ? ZkmDeobfuscator.findClinitXorSafe(cl, cfg.zkmNode) : 0L;
                long desKey = ck ^ clXor;
                if (ZkmDeobfuscator.containsLdc(cl, "DES/CBC/PKCS5Padding")) {
                    try { strs = ZkmDeobfuscator.extractAllClinitDesStrings(cl, desKey); } catch (Exception ignored) {}
                }
                if (ZkmDeobfuscator.containsLdc(cl, "DES/CBC/NoPadding")) {
                    try { numTables = ZkmDeobfuscator.extractClinitNoPaddingLongTables(cl, jc, desKey); } catch (Exception ignored) {}
                }
            }
            if (idx++ > 0) sb.append(",\n");
            sb.append("  ").append(jstr(jc)).append(": {\n");
            sb.append("    \"classKey\": ").append(ck == null ? "null" : ("\"" + ck + "\"")).append(",\n");
            sb.append("    \"strings\": [");
            for (int i = 0; i < strs.size(); i++) { if (i > 0) sb.append(", "); sb.append(jstr(strs.get(i))); }
            sb.append("],\n");
            sb.append("    \"numTables\": {");
            int ni = 0;
            for (Map.Entry<String, long[]> ne : numTables.entrySet()) {
                if (ni++ > 0) sb.append(", ");
                sb.append(jstr(ne.getKey())).append(": [");
                long[] arr = ne.getValue();
                for (int k = 0; k < arr.length; k++) { if (k > 0) sb.append(", "); sb.append("\"").append(arr[k]).append("\""); }
                sb.append("]");
            }
            sb.append("}\n  }");
        }
        sb.append("\n}\n");
        Files.writeString(Path.of(outJson), sb.toString(), StandardCharsets.UTF_8);
        System.out.println("Exported hybrid DES tables for " + idx + " classes -> " + outJson);
    }
}
