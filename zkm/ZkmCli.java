import java.util.Arrays;

/**
 * Unified CLI entrypoint for the ZKM pure-static deobfuscation toolkit (bin/zkm-deobf.jar).
 * Input JAR classes are NEVER loaded or executed on the host JVM.
 */
public final class ZkmCli {
    private ZkmCli() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || isHelp(args[0])) {
            printUsage();
            System.exit(args.length == 0 ? 1 : 0);
        }
        String cmd = args[0];
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        switch (cmd) {
            case "rewrite" -> ZkmRewriter.main(rest);
            case "flow-clean" -> ZkmFlowCleaner.main(rest);
            case "lambdas" -> RestoreLambdaSynthetics.main(rest);
            case "jnic-bridge" -> JnicZkmBridge.main(rest);
            case "cfg-polish" -> cn.openvape.flowdeobf.ControlFlowDeobfuscator.main(rest);
            case "island-clean" -> cn.openvape.flowdeobf.ConstantResidualIslandCleaner.main(rest);
            case "xor-strings" -> unlegit.zkm.ZkmXorStringDeobfuscator.main(rest);
            case "xor-nums" -> unlegit.zkm.ZkmXorIntLongDeobfuscator.main(rest);
            case "changelog" -> unlegit.zkm.ZkmChangeLogRenamer.main(rest);
            default -> {
                System.err.println("Unknown zkm command: " + cmd);
                printUsage();
                System.exit(1);
            }
        }
    }

    private static boolean isHelp(String s) {
        return "-h".equals(s) || "--help".equals(s) || "help".equals(s);
    }

    private static void printUsage() {
        System.err.println("Usage: zkm <command> [args...]");
        System.err.println();
        System.err.println("Commands (all 100% pure-static ASM; never loads/executes target classes):");
        System.err.println("  rewrite       <in.jar> <out.jar> <strings.txt> <report.txt> [extraSites|-] [liveKeys|-] [libs.jar|-] [prefixesCsv|-]");
        System.err.println("                Full auto-detected ZKM pipeline (LongKey, DES strings/nums, LocalIndy, flattening, flow clean, CFG polish).");
        System.err.println("  flow-clean    [clean-clinit-nopad|clean-dead-catches|fold-opaque] <args...>");
        System.err.println("                Standalone ZKM control-flow, fake-catch, and opaque-predicate cleaner.");
        System.err.println("  lambdas       <in.jar> <out.jar> [topClassesCsv]");
        System.err.println("                Restore ACC_SYNTHETIC and bridge capturing lambda handles for clean decompilation.");
        System.err.println("  jnic-bridge   <decode-jnic-zkm|export-hybrid-indy|export-call-keys|export-param-keys|export-hybrid-des> <args...>");
        System.err.println("                Bridge ZKM key solving with JNIC-backed hybrid classes.");
        System.err.println("  cfg-polish    <in.jar> <out.jar> <report.tsv> [flags...]");
        System.err.println("                Standalone CFG deobfuscator (sentinel/residual/switch polish).");
        System.err.println("  island-clean  <in.jar> <args...>");
        System.err.println("                Standalone constant residual island cleaner.");
        System.err.println("  xor-strings   <in.jar> <reportDir> [out.jar]");
        System.err.println("                ZKM 7-key XOR string table + rolling-XOR lookup deobfuscator.");
        System.err.println("  xor-nums      <in.jar> <reportDir> [out.jar]");
        System.err.println("                ZKM XOR (IJ)I and (IJ)J int/long lookup deobfuscator.");
        System.err.println("  changelog     <in.jar> <changelog.txt> <reportDir> [out.jar]");
        System.err.println("                Apply a ZKM changeLogFileOut mapping in reverse.");
    }
}
