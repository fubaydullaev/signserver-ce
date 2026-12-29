import java.io.ByteArrayInputStream;
import java.nio.file.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.util.encoders.Hex;

/** Offline direct and indirect rollover evidence; only certificate zero is trusted. */
public final class NamedInterop {
    private static boolean controls;
    private final X509Certificate[] certificates = new X509Certificate[7];
    private final X509CRL[] evidence = new X509CRL[33];
    private static int checks, mismatches, profiles;

    private NamedInterop(CertificateFactory factory, String record) throws Exception {
        String[] row = record.split("\\|", -1);
        if (row.length != (controls ? 21 : 40)) throw new IllegalArgumentException("Expected 40 public objects");
        for (int i = 0; i < row.length; ++i) {
            ByteArrayInputStream der = new ByteArrayInputStream(Hex.decode(row[i]));
            if (i < 7) certificates[i] = (X509Certificate)factory.generateCertificate(der);
            else evidence[i - 7] = (X509CRL)factory.generateCRL(der);
            if (der.available() != 0) throw new IllegalArgumentException("Trailing DER data");
        }
    }

    private void test(String label, int target, int[] signers, int[] lists, String expected, int expectedTarget)
        throws Exception {
        List<Object> store = new ArrayList<>();
        store.add(certificates[0]);
        store.add(certificates[target]);
        for (int id : signers) store.add(certificates[id]);
        for (int id : lists) store.add(evidence[id - 7]);
        int failed = target;
        String result = "valid";
        String message = "";
        for (int i = 0; i <= signers.length; ++i) {
            failed = i == signers.length ? target : signers[i];
            List<X509Certificate> path = new ArrayList<>();
            path.add(certificates[failed]);
            if ((failed == 4 || failed == 5) && store.contains(certificates[1])) path.add(certificates[1]);
            try {
                PkixPolicyValidator.validate(path, Collections.singleton(new TrustAnchor(certificates[0], null)),
                    Date.from(java.time.Instant.parse("2026-12-22T00:00:00Z")), Collections.emptySet(),
                    false, false, false, true, true, store, null);
            } catch (CertPathValidatorException ex) {
                if (ex.getIndex() != 0) throw ex;
                message = ex.getMessage();
                result = message.startsWith("Certificate revocation after ") ? "revoked" : "reject";
                break;
            }
        }
        if (failed != expectedTarget || !result.equals(expected)) {
            if (profiles == 0) System.err.println(label + " " + failed + " " + result + " " + message);
            mismatches++;
        }
        checks++;
    }

    private void run() throws Exception {
            if (controls) {
        test("Noncritical issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 9 }, "reject", 3);
        test("Missing directoryName", 3, new int[] { 1, 4 }, new int[] { 7, 8, 10 }, "reject", 3);
        test("Ambiguous issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 11 }, "reject", 3);
        test("Unknown critical extension", 3, new int[] { 1, 4 }, new int[] { 7, 8, 12 }, "reject", 3);
        test("Duplicate identity", 3, new int[] { 1, 4 }, new int[] { 7, 8, 13 }, "reject", 3);
        test("Collision then actual issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 14 }, "revoked", 3);
        test("Inherited noncritical issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 15 }, "reject", 3);
        test("Inherited unknown extension", 3, new int[] { 1, 4 }, new int[] { 7, 8, 16 }, "reject", 3);
        test("Foreign serial control", 3, new int[] { 1, 4 }, new int[] { 7, 8, 17 }, "valid", 3);
        test("Matching serial control", 3, new int[] { 1, 4 }, new int[] { 7, 8, 18 }, "revoked", 3);
        test("Empty delegated CRL", 3, new int[] { 1, 4 }, new int[] { 7, 8, 19 }, "valid", 3);
        test("Ambiguous delta issuer", 3, new int[] { 1, 4 }, new int[] { 7, 8, 19, 20 }, "reject", 3);
            return;
        }
        test("Named complete", 2, new int[] { 1 }, new int[] { 7, 11 }, "valid", 2);
            test("Named complete revoked", 2, new int[] { 1 }, new int[] { 7, 12 }, "revoked", 2);
            test("Named delta revoked", 2, new int[] { 1 }, new int[] { 7, 11, 13 }, "revoked", 2);
            test("Named replacement reasons", 2, new int[] { 1 }, new int[] { 7, 14, 15 }, "valid", 2);
            test("Only one partition", 2, new int[] { 1 }, new int[] { 7, 14 }, "reject", 2);
            test("Missing signer status", 2, new int[] { 1 }, new int[] { 11 }, "reject", 1);
            test("Signer status wrong DP", 2, new int[] { 1 }, new int[] { 17, 11 }, "reject", 1);
            test("Leaf wrong DP", 2, new int[] { 1 }, new int[] { 7, 16 }, "reject", 2);
            test("No replacement", 2, new int[] {  }, new int[] { 7, 11 }, "reject", 2);
            test("Revoked replacement", 2, new int[] { 1 }, new int[] { 8, 11 }, "revoked", 1);
            test("Delta revoked replacement", 2, new int[] { 1 }, new int[] { 7, 29, 11 }, "revoked", 1);
            test("Indirect complete", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18 }, "valid", 3);
            test("Indirect complete revoked", 3, new int[] { 1, 4 }, new int[] { 7, 9, 19 }, "revoked", 3);
            test("Other issuer serial collision", 3, new int[] { 1, 4 }, new int[] { 7, 9, 20 }, "valid", 3);
            test("Indirect delta revoked", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 21 }, "revoked", 3);
            test("Other issuer delta collision", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 22 }, "valid", 3);
            test("Indirect partitioned", 3, new int[] { 1, 4 }, new int[] { 7, 9, 25, 26 }, "valid", 3);
            test("Indirect partitioned revoked", 3, new int[] { 1, 4 }, new int[] { 7, 9, 27, 26 }, "revoked", 3);
            test("Indirect missing coverage", 3, new int[] { 1, 4 }, new int[] { 7, 9, 25 }, "reject", 3);
            test("No indirect flag", 3, new int[] { 1, 4 }, new int[] { 7, 9, 23 }, "reject", 3);
            test("Wrong delegate name", 6, new int[] { 1, 4 }, new int[] { 7, 9, 18 }, "reject", 6);
            test("Wrong indirect DP", 3, new int[] { 1, 4 }, new int[] { 7, 9, 24 }, "reject", 3);
            test("Missing delegate", 3, new int[] { 1 }, new int[] { 7, 9, 18 }, "reject", 3);
            test("Missing link for delegate", 3, new int[] { 4 }, new int[] { 7, 9, 18 }, "reject", 4);
            test("Unauthorized key usage", 3, new int[] { 1, 5 }, new int[] { 7, 9, 18 }, "reject", 3);
            test("Missing delegate status", 3, new int[] { 1, 4 }, new int[] { 7, 18 }, "reject", 4);
            test("Missing CA link status", 3, new int[] { 1, 4 }, new int[] { 9, 18 }, "reject", 1);
            test("Revoked delegate", 3, new int[] { 1, 4 }, new int[] { 7, 10, 18 }, "revoked", 4);
            test("Delta revoked delegate", 3, new int[] { 1, 4 }, new int[] { 7, 9, 30, 18 }, "revoked", 4);
            test("Revoked CA above delegate", 3, new int[] { 1, 4 }, new int[] { 8, 9, 18 }, "revoked", 1);
            test("Wrong indirect key", 3, new int[] { 1, 4 }, new int[] { 7, 9, 28 }, "reject", 3);
            test("No certificateIssuer defaults to list issuer", 3, new int[] { 1, 4 }, new int[] { 7, 9, 31 }, "valid", 3);
            test("User scope with independent link status", 2, new int[] { 1 }, new int[] { 7, 32 }, "valid", 2);
            test("User scope missing link coverage", 2, new int[] { 1 }, new int[] { 32 }, "reject", 1);
            test("CA scope excludes leaf", 2, new int[] { 1 }, new int[] { 7, 33 }, "reject", 2);
            test("Inherited matching issuer", 3, new int[] { 1, 4 }, new int[] { 7, 9, 34 }, "revoked", 3);
            test("Inherited unrelated issuer", 3, new int[] { 1, 4 }, new int[] { 7, 9, 35 }, "valid", 3);
            test("Inherited matching delta issuer", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 36 }, "revoked", 3);
            test("Inherited unrelated delta issuer", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 37 }, "valid", 3);
            test("Other indirect endpoint delta", 3, new int[] { 1, 4 }, new int[] { 7, 9, 18, 38 }, "valid", 3);
            test("Other replacement endpoint delta", 2, new int[] { 1 }, new int[] { 7, 11, 39 }, "valid", 2);
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) throw new IllegalArgumentException("Expected multi-cases.vec named-lists.vec");
        controls = args.length == 3 && "--issuer-controls".equals(args[2]);
        if (args.length == 3 && !controls) throw new IllegalArgumentException("Unknown test mode");
        PkixExplicitInterop.install(args[0]);
        CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
        for (String line : Files.readAllLines(Paths.get(args[1]))) {
            new NamedInterop(factory, line).run();
            profiles++;
        }
        System.out.println(checks + " named rollover checks, " + mismatches + " unexpected outcomes");
        if (profiles != 20 || checks != (controls ? 240 : 820) || mismatches != 0) throw new IllegalStateException("Named rollover mismatch");
    }
}