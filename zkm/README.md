# `zkm/` — Pure-Static Zelix KlassMaster (ZKM) Deobfuscator

Pure-static ASM 9 bytecode deobfuscation toolkit for ZKM-obfuscated JARs. **Never defines, loads, or executes target classes on the host JVM.**

Prebuilt runnable fat JAR: [`../bin/zkm-deobf.jar`](../bin/zkm-deobf.jar) (wrapper: [`../bin/zkm.bat`](../bin/zkm.bat)).

## Capabilities
- **Auto-detection (`rewrite`)**: Detects ZKM LongKey permutation runtime classes/tables, per-class DES/CBC string & int/long decryptors, and local `invokedynamic` member-hiding bootstraps without manual configuration.
- **Interprocedural key solving**: Forward constant/symbolic propagation + iterative backward key inversion across primitive and `Object[]`-packed call sites (`ZkmDeobfuscator`, `ZkmLongKeyEngine`, `ZkmDesHelper`, `LocalIndyDecoder`).
- **Control-flow & flattening recovery**: Strips fake ZKM identity catch blocks (`catch (Ex e) { throw a(e); }`), solves flattened dispatchers (`ZkmFlatteningSolver`), folds proven-constant opaque predicates (`ZkmFlowCleaner`), and runs safe per-class CFG polish (`cn.openvape.flowdeobf.ControlFlowDeobfuscator`).
- **JNIC / hybrid bridge (`jnic-bridge`)**: Extracts ZKM key/DES/indy metadata for hybrid classes whose methods are backed by native JNI libraries (`JnicZkmBridge`).
- **Lambda restoration (`lambdas`)**: Restores `ACC_SYNTHETIC` and wraps capturing constructor/non-private `LambdaMetafactory` handles so decompilers emit clean Java lambdas (`RestoreLambdaSynthetics`).
- **ZKM XOR & ChangeLog helpers (`xor-strings`, `xor-nums`, `changelog`)**: Recovers ZKM 7-key XOR string tables, rolling-XOR `(II)` helpers, `(IJ)I`/`(IJ)J` XOR numeric helpers, and reverses ZKM `changeLogFileOut` mappings (`unlegit.zkm.*`).

## Usage

```bash
# Full auto-detected ZKM rewrite pipeline (recommended first pass)
bin/zkm.bat rewrite <in.jar> <out.jar> <strings.txt> <report.txt> [extraSites|-] [liveKeys|-] [libs.jar|-] [prefixesCsv|-]

# Restore lambda synthetic bridges before decompiling
bin/zkm.bat lambdas <in.jar> <out.jar> [topClassesCsv]

# Standalone flow / opaque-predicate cleaning
bin/zkm.bat flow-clean <in.jar> <out.jar> [libs.jar]
bin/zkm.bat flow-clean clean-clinit-nopad <in.jar> <out.jar> <libs.jar>
bin/zkm.bat flow-clean clean-dead-catches <in.jar> <outDir> <class...>
bin/zkm.bat flow-clean fold-opaque <in.jar> <outDir> [--getters <tsv>] <class...>

# JNIC hybrid bridge subcommands
bin/zkm.bat jnic-bridge decode-jnic-zkm <dec.jar> <jnicKeyTsv|-> <liveKeyTsv|-> <blobs.json> <out.json>
bin/zkm.bat jnic-bridge export-hybrid-des <in.jar> <out.json> [extraSites|- [prefixesCsv|-]]

# Standalone XOR string/number passes & changelog renamer
bin/zkm.bat xor-strings <in.jar> <reportDir> [out.jar]
bin/zkm.bat xor-nums    <in.jar> <reportDir> [out.jar]
bin/zkm.bat changelog   <in.jar> <changelog.txt> <reportDir> [out.jar]

# Standalone CFG polish / constant residual island cleanup
bin/zkm.bat cfg-polish   <in.jar> <out.jar> <report.tsv> [flags...]
bin/zkm.bat island-clean <in.jar> [args...]
```

Or invoke directly on any OS with JDK 21+:
```bash
java -jar bin/zkm-deobf.jar <command> [args...]
```

## Rebuilding from Source
```bash
python scripts/build_jars.py
```
