package org.jetbrains.java.decompiler;

import org.jetbrains.java.decompiler.main.decompiler.ConsoleDecompiler;
import org.jetbrains.java.decompiler.main.decompiler.OptionParser;
import org.jetbrains.java.decompiler.main.extern.IFernflowerPreferences;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

public class DeobfModeTest {

  @Test
  public void testDeobfOptionParsing() {
    Map<String, Object> opts = new HashMap<>();
    OptionParser.parse("-dbf=1", opts);
    Assertions.assertEquals("1", opts.get(IFernflowerPreferences.DEOBF_MODE));

    Map<String, Object> opts2 = new HashMap<>();
    OptionParser.parse("--no-deobf-mode", opts2);
    Assertions.assertEquals("0", opts2.get(IFernflowerPreferences.DEOBF_MODE));

    Assertions.assertEquals("1", IFernflowerPreferences.DEFAULTS.get(IFernflowerPreferences.DEOBF_MODE));
  }

  @Test
  public void testDeobfFixesDoubleBoxingAndByteLoop(@TempDir Path tmp) throws Exception {
    Path src = tmp.resolve("Repro.java");
    String code = """
      public class Repro {
        public static Object[] boxDouble() {
          return new Object[]{null, 0.55D, 63.1D, 12.960000991821289D};
        }
        public static int loop4(int n, double[] arr) {
          int sum = 0;
          for (int i = 0; i < n * 4; i += 4) {
            sum += (int) arr[i];
          }
          return sum;
        }
        public static int bigConst() {
          int x = 50000;
          return x;
        }
      }
      """;
    Files.writeString(src, code);
    Path clsDir = tmp.resolve("cls");
    Files.createDirectories(clsDir);
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    Assertions.assertNotNull(compiler, "JDK compiler required");
    int rc = compiler.run(null, null, null, "-g:none", "-d", clsDir.toString(), src.toString());
    Assertions.assertEquals(0, rc);

    Path outDir = tmp.resolve("out");
    Files.createDirectories(outDir);
    ConsoleDecompiler.main(new String[]{"-dbf=1", "-log=ERROR", clsDir.resolve("Repro.class").toString(), outDir.toString()});

    String decompiled = Files.readString(outDir.resolve("Repro.java"));
    // 1. Double constants inside Object[] must NEVER be narrowed to float (0.55F / 63.1F)
    Assertions.assertFalse(decompiled.contains("0.55F"), "Double 0.55 narrowed to 0.55F:\n" + decompiled);
    Assertions.assertFalse(decompiled.contains("63.1F"), "Double 63.1 narrowed to 63.1F:\n" + decompiled);
    // 2. Loop counter initialized to 0 and incremented by 4 must stay `int`, NEVER `byte`
    Assertions.assertFalse(decompiled.contains("for (byte "), "Loop counter narrowed to byte:\n" + decompiled);
    // 3. Large integer literal 50000 must NOT turn into a unicode char literal
    Assertions.assertTrue(decompiled.contains("50000"), "50000 turned into char:\n" + decompiled);

    // 4. Verify decompiled output re-compiles cleanly with javac!
    Path recompileDir = tmp.resolve("recomp");
    Files.createDirectories(recompileDir);
    int rc2 = compiler.run(null, null, null, "-d", recompileDir.toString(), outDir.resolve("Repro.java").toString());
    Assertions.assertEquals(0, rc2, "Recompile failed:\n" + decompiled);
  }
}
