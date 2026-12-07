import org.objectweb.asm.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class NativeZkmExtras {
    public static final class LocalIndyData {
        public final int size;
        public final String[] rawA;
        public final String[] directClassA;
        public final int tagGF, tagPF, tagGS, tagPS, tagVirt, tagStat, tagSpec, elseOp;
        public LocalIndyData(int size, String[] rawA, String[] directClassA,
                             int tagGF, int tagPF, int tagGS, int tagPS,
                             int tagVirt, int tagStat, int tagSpec, int elseOp) {
            this.size = size; this.rawA = rawA; this.directClassA = directClassA;
            this.tagGF = tagGF; this.tagPF = tagPF; this.tagGS = tagGS; this.tagPS = tagPS;
            this.tagVirt = tagVirt; this.tagStat = tagStat; this.tagSpec = tagSpec; this.elseOp = elseOp;
        }
    }

    public static final class SlotXorData {
        public final int slotXor;
        public final String arrayField;
        public final String methodKey;
        public SlotXorData(int slotXor, String arrayField, String methodKey) {
            this.slotXor = slotXor; this.arrayField = arrayField; this.methodKey = methodKey;
        }
    }

    public static final class NoPadBlock {
        public final String field;
        public final List<String> blobs;
        public NoPadBlock(String field, List<String> blobs) { this.field = field; this.blobs = blobs; }
    }

    public static final class ClinitDesData {
        public final boolean hasXor;
        public final long clinitXor;
        public final List<String> pkcsBlobs;
        public final List<NoPadBlock> noPadBlocks;
        public ClinitDesData(boolean hasXor, long clinitXor, List<String> pkcsBlobs, List<NoPadBlock> noPadBlocks) {
            this.hasXor = hasXor; this.clinitXor = clinitXor; this.pkcsBlobs = pkcsBlobs; this.noPadBlocks = noPadBlocks;
        }
    }

    public final Map<String, int[]> shiftTables = new HashMap<>();
    public final Map<String, LocalIndyData> localIndys = new HashMap<>();
    public final Map<String, Map<String, SlotXorData>> slotXors = new HashMap<>();
    public final Map<String, ClinitDesData> clinitDes = new HashMap<>();
    public final Map<String, String> keyFields = new HashMap<>();
    public final Map<String, Map<String, String>> bsmKinds = new HashMap<>();

    private static String rstr(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        byte[] b = new byte[len];
        dis.readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    public static NativeZkmExtras load(String path) throws IOException {
        NativeZkmExtras ex = new NativeZkmExtras();
        if (path == null || !new File(path).exists()) return ex;
        try (DataInputStream dis = new DataInputStream(new BufferedInputStream(new FileInputStream(path)))) {
            int nSt = dis.readInt();
            for (int i = 0; i < nSt; i++) {
                String cls = rstr(dis);
                int[] arr = new int[64];
                for (int k = 0; k < 64; k++) arr[k] = dis.readInt();
                ex.shiftTables.put(cls, arr);
            }
            int nLi = dis.readInt();
            for (int i = 0; i < nLi; i++) {
                String cls = rstr(dis);
                int sz = dis.readInt();
                String[] rawA = new String[sz];
                String[] directA = new String[sz];
                int nRaw = dis.readInt();
                for (int k = 0; k < nRaw; k++) {
                    int idx = dis.readInt();
                    String s = rstr(dis);
                    if (idx >= 0 && idx < sz) rawA[idx] = s;
                }
                int nDir = dis.readInt();
                for (int k = 0; k < nDir; k++) {
                    int idx = dis.readInt();
                    String s = rstr(dis);
                    if (idx >= 0 && idx < sz) directA[idx] = s;
                }
                int tGF = dis.readInt(), tPF = dis.readInt(), tGS = dis.readInt(), tPS = dis.readInt();
                int tVirt = dis.readInt(), tStat = dis.readInt(), tSpec = dis.readInt();
                String em = rstr(dis);
                int elseOp = switch (em) {
                    case "findVirtual" -> Opcodes.INVOKEVIRTUAL;
                    case "findStatic" -> Opcodes.INVOKESTATIC;
                    default -> Opcodes.INVOKESPECIAL;
                };
                ex.localIndys.put(cls, new LocalIndyData(sz, rawA, directA, tGF, tPF, tGS, tPS, tVirt, tStat, tSpec, elseOp));
            }
            int nSx = dis.readInt();
            for (int i = 0; i < nSx; i++) {
                String cls = rstr(dis);
                int cnt = dis.readInt();
                Map<String, SlotXorData> m = new HashMap<>();
                for (int k = 0; k < cnt; k++) {
                    String kind = rstr(dis);
                    int sx = dis.readInt();
                    String af = rstr(dis);
                    String mk = rstr(dis);
                    m.put(kind, new SlotXorData(sx, af.isEmpty() ? null : af, mk.isEmpty() ? null : mk));
                }
                ex.slotXors.put(cls, m);
            }
            int nCd = dis.readInt();
            for (int i = 0; i < nCd; i++) {
                String cls = rstr(dis);
                long cx = dis.readLong();
                boolean hasXor = dis.readByte() != 0;
                int nPk = dis.readInt();
                List<String> pks = new ArrayList<>();
                for (int k = 0; k < nPk; k++) pks.add(rstr(dis));
                int nNp = dis.readInt();
                List<NoPadBlock> nps = new ArrayList<>();
                for (int k = 0; k < nNp; k++) {
                    String fld = rstr(dis);
                    int nb = dis.readInt();
                    List<String> bl = new ArrayList<>();
                    for (int j = 0; j < nb; j++) bl.add(rstr(dis));
                    nps.add(new NoPadBlock(fld.isEmpty() ? null : fld, bl));
                }
                ex.clinitDes.put(cls, new ClinitDesData(hasXor, cx, pks, nps));
            }
            int nKf = dis.readInt();
            for (int i = 0; i < nKf; i++) {
                ex.keyFields.put(rstr(dis), rstr(dis));
            }
            if (dis.available() > 0) {
                int nBk = dis.readInt();
                for (int i = 0; i < nBk; i++) {
                    String cls = rstr(dis);
                    int cnt = dis.readInt();
                    Map<String, String> bm = new HashMap<>();
                    for (int k = 0; k < cnt; k++) bm.put(rstr(dis), rstr(dis));
                    ex.bsmKinds.put(cls, bm);
                }
            }
        }
        System.out.printf("Loaded NativeZkmExtras: shiftTables=%d localIndys=%d slotXors=%d clinitDes=%d keyFields=%d bsmKinds=%d%n",
                ex.shiftTables.size(), ex.localIndys.size(), ex.slotXors.size(), ex.clinitDes.size(), ex.keyFields.size(), ex.bsmKinds.size());
        return ex;
    }
}
