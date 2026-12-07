# `verify/` — Static Post-Decompilation & Rebuild Verifiers

Pure-static ASM 9 verification tools for catching silent decompiler and recompile bugs after deobfuscating, decompiling, and rebuilding a Java project. **Never loads or executes target bytecode.**

Prebuilt runnable fat JAR: [`../bin/verify-tools.jar`](../bin/verify-tools.jar) (wrapper: [`../bin/verify.bat`](../bin/verify.bat)).

## Tools

| Subcommand | Class | Purpose |
|---|---|---|
| `boxing` | [`AuditObjectArrayBoxing.java`](AuditObjectArrayBoxing.java) | Tracks `ANEWARRAY java/lang/Object` lengths and exact boxed types stored into each index across `([Ljava/lang/Object;)` calls, flagging `LEN_BUG` / `CAST_BUG` mismatches against callee `CHECKCAST` instructions. |
| `supers` | [`AuditSuperCalls.java`](AuditSuperCalls.java) | Scans every superclass `INVOKESPECIAL` (`super.foo(...)`) in a bytecode JAR and verifies the decompiled `.java` source retains `super.foo(` (catches infinite-recursion `this.foo()` decompiler regressions). |
| `parity` | [`BytecodeParityCheck.java`](BytecodeParityCheck.java) | Compares rebuilt `.class` files against the original JAR class-by-class (superclass, fields, non-synthetic methods, missing methods, instruction counts, and `native` method counts). |

## Usage

```bash
# Audit compiled classes or JAR for Object[] boxing/cast/length mismatches
bin/verify.bat boxing <classesDirOrJar>

# Verify superclass INVOKESPECIAL preservation in decompiled Java sources
bin/verify.bat supers <bytecode.jar> <srcRoot>

# Check class/method/field/instruction parity between rebuilt classes and original JAR
bin/verify.bat parity <compiledClassesDir> <orig.jar> <pkg/ClassA> [pkg/ClassB ...]
```

Or invoke directly on any OS with JDK 21+:
```bash
java -jar bin/verify-tools.jar <boxing|supers|parity> [args...]
```

## Rebuilding from Source
```bash
python scripts/build_jars.py
```
