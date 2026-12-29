import java.io.ByteArrayInputStream;
import java.net.URL;
import java.math.BigInteger;
import java.security.Signature;
import org.bouncycastle.asn1.*;
import java.nio.file.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.*;
import org.bouncycastle.util.encoders.Hex;
import org.signserver.validationservice.server.CRLValidator;
import org.signserver.validationservice.common.Validation;

/** Runs the application CRL validator with synthetic chain lookup and local CRL paths. */
public final class ServerCrlInterop extends CRLValidator {
    private final List<Certificate> chain = new ArrayList<>();
    private final List<URL> lists = new ArrayList<>();

    @Override
    public List<Certificate> getCertificateChain(Certificate target) {
        return new ArrayList<>(chain);
    }
    @Override
    protected List<URL> getIssuerCRLPaths(Certificate target) {
        return lists;
    }
    @Override
    protected boolean isTrustAnchor(java.security.cert.X509Certificate cert) {
        return chain.get(1).equals(cert);
    }
    // Re-sign only these public test lists with their documented toy scalars.
    // The application evaluates dates using the system clock.
    static byte[] evidence(String hex, int scalar, List<Certificate> chain) throws Exception {
        ASN1Sequence list = ASN1Sequence.getInstance(Hex.decode(hex));
        ASN1Sequence tbs = ASN1Sequence.getInstance(list.getObjectAt(0));
        ASN1EncodableVector fields = new ASN1EncodableVector();
        for(int i = 0; i < tbs.size(); ++i) {
            fields.add(i == 4 ? new ASN1UTCTime("271201000000Z") : tbs.getObjectAt(i));
        }
        DERSequence updated = new DERSequence(fields);
        Certificate issuer = chain.get(2 - scalar);
        PkixExplicitInterop.TestPublic key = (PkixExplicitInterop.TestPublic)issuer.getPublicKey();
        var domain = key.parameters.getParameters();
        BigInteger d = BigInteger.valueOf(scalar);
        if(!domain.getG().multiply(d).normalize().equals(key.parameters.getQ().normalize()))
            throw new IllegalArgumentException("Unexpected fixture issuer");
        Signature signature = Signature.getInstance("OZMST-SYNTHETIC-EXPLICIT","BC");
        signature.initSign(new PkixExplicitInterop.TestPrivate(
            new org.bouncycastle.crypto.params.ECPrivateKeyParameters(d, domain), new byte[0]));
        signature.update(updated.getEncoded("DER"));
        return new DERSequence(new ASN1Encodable[]{updated,list.getObjectAt(1),
            new DERBitString(signature.sign())}).getEncoded("DER");
    }

    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        CertificateFactory factory = CertificateFactory.getInstance("X.509","BC");
        Path tmp = Files.createTempDirectory("synthetic-status-");
        int profiles = 0;
        try {
            for(String line : Files.readAllLines(Paths.get(args[1]))) {
                String[] fields = line.split("\\|");
                ServerCrlInterop worker = new ServerCrlInterop();
                for(int id : new int[]{1,0}) worker.chain.add(factory.generateCertificate(new ByteArrayInputStream(Hex.decode(fields[id]))));
                Certificate target = factory.generateCertificate(new ByteArrayInputStream(Hex.decode(fields[3])));
                for(int id : new int[]{4,5,6,7,8}) {
                    Path file = tmp.resolve(id + ".crl");
                    byte[] encoded = evidence(fields[id >= 7 ? 5 : id], id == 4 ? 1 : 2, worker.chain);
                    if(id == 7) encoded[encoded.length - 1] ^= 1;
                    Files.write(file, encoded);
                    if(id >= 6) worker.lists.remove(1);
                    worker.lists.add(file.toUri().toURL());
                    if(id == 4) continue;
                    Validation result = worker.validate(target, new Properties());
                    if(id == 7 && !result.getStatusMessage().contains("Cannot verify CRL"))
                        throw new IllegalStateException(result.getStatusMessage());
                    boolean good = id == 5 || id == 8;
                    Validation.Status expected = good ? Validation.Status.VALID : Validation.Status.DONTVERIFY;
                    boolean revoked = result.getStatusMessage().contains("Certificate revocation after ");
                    if(result.getStatus() != expected || revoked != (id == 6)) {
                        throw new IllegalStateException("Profile " + profiles + " list " + id + ": " + result.getStatusMessage());
                    }
                }
                ++profiles;
            }
            if(profiles != 20) throw new IllegalStateException("Incomplete profile inventory");
            System.out.println("SignServer CRLValidator: 40 valid, 20 revoked, 20 bad signatures rejected");
        } finally {
            for(int id : new int[]{4,5,6,7,8}) Files.deleteIfExists(tmp.resolve(id + ".crl"));
            Files.delete(tmp);
        }
    }
}