import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import java.io.*;
import java.util.*;
import java.util.zip.*;

/**
 * Checks EVERY class in a bytecode JAR for ANY `INVOKESPECIAL` to a superclass
 * non-<init> method (`super.foo(...)`) and verifies that the corresponding Java file in
 * `<srcRoot>` actually contains `super.foo(` (catching Vineflower super-call regressions).
 *
 * Usage: AuditSuperCalls <bytecodeJar> <srcRoot>
 */
public class AuditSuperCalls {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: AuditSuperCalls <bytecodeJar> <srcRoot>");
            System.exit(1);
        }
        String jarPath = args[0];
        String srcRoot = args[1];
        int totalSuper = 0, missingSuper = 0;
        try (ZipFile zf = new ZipFile(jarPath)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                if (!ze.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                new ClassReader(zf.getInputStream(ze).readAllBytes()).accept(cn, 0);
                if (cn.superName == null || cn.superName.equals("java/lang/Object")) continue;
                for (MethodNode m : cn.methods) {
                    if (m.instructions == null) continue;
                    for (AbstractInsnNode ins : m.instructions) {
                        if (ins instanceof MethodInsnNode mi && mi.getOpcode() == Opcodes.INVOKESPECIAL) {
                            if (!mi.name.equals("<init>") && !mi.owner.equals(cn.name)) {
                                totalSuper++;
                                File jf = new File(srcRoot, cn.name + ".java");
                                if (!jf.exists()) continue;
                                String src = java.nio.file.Files.readString(jf.toPath());
                                if (!src.contains("super." + mi.name + "(")) {
                                    missingSuper++;
                                    System.out.println("MISSING_SUPER: " + cn.name + "." + m.name + m.desc
                                            + " -> INVOKESPECIAL " + mi.owner + "." + mi.name + mi.desc);
                                }
                            }
                        }
                    }
                }
            }
        }
        System.out.println("Total superclass INVOKESPECIAL sites: " + totalSuper + ", missing `super.X(` in Java: " + missingSuper);
    }
}
