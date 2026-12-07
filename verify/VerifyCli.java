import java.util.Arrays;

/**
 * Unified CLI entrypoint for post-decompilation static bytecode/source verifiers (bin/verify-tools.jar).
 * Pure-static ASM analysis; never loads or executes target classes.
 */
public final class VerifyCli {
    private VerifyCli() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || isHelp(args[0])) {
            printUsage();
            System.exit(args.length == 0 ? 1 : 0);
        }
        String cmd = args[0];
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        switch (cmd) {
            case "boxing" -> AuditObjectArrayBoxing.main(rest);
            case "supers" -> AuditSuperCalls.main(rest);
            case "parity" -> BytecodeParityCheck.main(rest);
            default -> {
                System.err.println("Unknown verify command: " + cmd);
                printUsage();
                System.exit(1);
            }
        }
    }

    private static boolean isHelp(String s) {
        return "-h".equals(s) || "--help".equals(s) || "help".equals(s);
    }

    private static void printUsage() {
        System.err.println("Usage: verify <command> [args...]");
        System.err.println();
        System.err.println("Commands (pure-static ASM; never executes target code):");
        System.err.println("  boxing  <classesDirOrJar>");
        System.err.println("          Audit Object[]-packed calls for array length and boxed-type cast mismatches.");
        System.err.println("  supers  <bytecodeJar> <srcRoot>");
        System.err.println("          Verify every superclass INVOKESPECIAL preserved `super.X(` in decompiled Java source.");
        System.err.println("  parity  <compiledClassesDir> <origJar> <internal/ClassName...>");
        System.err.println("          Compare superclass, fields, methods, instruction counts, and native counts vs original JAR.");
    }
}
