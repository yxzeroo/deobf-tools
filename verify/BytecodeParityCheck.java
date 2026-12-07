import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;

public class BytecodeParityCheck {
    static ClassNode readClass(byte[] bytes) {
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return cn;
    }

    static int countRealInsns(MethodNode mn) {
        int c = 0;
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n.getOpcode() >= 0) c++;
        }
        return c;
    }

    static Map<String, MethodNode> methodMap(ClassNode cn) {
        Map<String, MethodNode> m = new LinkedHashMap<>();
        for (MethodNode mn : cn.methods) {
            if ((mn.access & Opcodes.ACC_SYNTHETIC) != 0 || (mn.access & Opcodes.ACC_BRIDGE) != 0) continue;
            if (mn.name.startsWith("lambda$") || mn.name.startsWith("access$")) continue;
            m.put(mn.name + mn.desc, mn);
        }
        return m;
    }

    static Set<String> fieldSet(ClassNode cn) {
        Set<String> s = new LinkedHashSet<>();
        for (FieldNode fn : cn.fields) {
            if ((fn.access & Opcodes.ACC_SYNTHETIC) != 0) continue;
            if (fn.name.equals("$VALUES")) continue;
            s.add(fn.name + ":" + fn.desc);
        }
        return s;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: BytecodeParityCheck <compiledClassesDir> <origJar> <internal/ClassName...>");
            System.exit(1);
        }
        Path classesDir = Paths.get(args[0]);
        Path jarPath = Paths.get(args[1]);
        List<String> targets = Arrays.asList(args).subList(2, args.length);
        try (JarFile jf = new JarFile(jarPath.toFile())) {
            for (String internal : targets) {
                JarEntry je = jf.getJarEntry(internal + ".class");
                Path compiled = classesDir.resolve(internal + ".class");
                if (je == null || !Files.exists(compiled)) {
                    System.out.println("MISSING: " + internal + " (jar=" + (je != null) + ", compiled=" + Files.exists(compiled) + ")");
                    continue;
                }
                ClassNode orig;
                try (InputStream is = jf.getInputStream(je)) {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int r;
                    while ((r = is.read(buf)) != -1) baos.write(buf, 0, r);
                    orig = readClass(baos.toByteArray());
                }
                ClassNode rebuilt = readClass(Files.readAllBytes(compiled));
                Set<String> origF = fieldSet(orig);
                Set<String> rebF = fieldSet(rebuilt);
                int commonF = 0;
                for (String f : origF) if (rebF.contains(f)) commonF++;
                Map<String, MethodNode> origM = methodMap(orig);
                Map<String, MethodNode> rebM = methodMap(rebuilt);
                int commonM = 0;
                int origInsns = 0, rebInsns = 0;
                int missingM = 0;
                for (Map.Entry<String, MethodNode> e : origM.entrySet()) {
                    if (rebM.containsKey(e.getKey())) {
                        commonM++;
                        origInsns += countRealInsns(e.getValue());
                        rebInsns += countRealInsns(rebM.get(e.getKey()));
                    } else {
                        missingM++;
                    }
                }
                int origNative = 0, rebNative = 0;
                for (MethodNode mn : orig.methods) if ((mn.access & Opcodes.ACC_NATIVE) != 0) origNative++;
                for (MethodNode mn : rebuilt.methods) if ((mn.access & Opcodes.ACC_NATIVE) != 0) rebNative++;
                System.out.printf("%-52s | super=%s | fields=%d/%d | methods=%d/%d (miss=%d) | insns=%d->%d | native=%d->%d%n",
                    internal,
                    Objects.equals(orig.superName, rebuilt.superName) ? "OK" : (orig.superName + "->" + rebuilt.superName),
                    commonF, origF.size(),
                    commonM, origM.size(), missingM,
                    origInsns, rebInsns,
                    origNative, rebNative);
            }
        }
    }
}
