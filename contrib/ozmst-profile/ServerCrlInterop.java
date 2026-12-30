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
        return signList(list,updated,scalar,chain);
    }

    // Numbered synthetic evidence for the deployed worker and local path checks.
    static byte[] numbered(String hex, int number, int base, List<Certificate> chain) throws Exception {
        return numbered(hex,number,base,chain,-1);
    }

    private static byte[] numbered(String hex, int number, int base, List<Certificate> chain,
                                   int reason) throws Exception {
        ASN1Sequence list = ASN1Sequence.getInstance(Hex.decode(hex));
        ASN1Sequence tbs = ASN1Sequence.getInstance(list.getObjectAt(0));
        ASN1EncodableVector fields = new ASN1EncodableVector();
        for (int i = 0; i < tbs.size(); ++i) {
            if (i == 4) {
                fields.add(new ASN1UTCTime("271201000000Z"));
            } else if (i == 5 && reason >= 0) {
                ASN1Sequence entries = ASN1Sequence.getInstance(tbs.getObjectAt(i));
                if (entries.size() != 1) throw new IllegalArgumentException("Expected one synthetic entry");
                ASN1Sequence entry = ASN1Sequence.getInstance(entries.getObjectAt(0));
                var reasons = new org.bouncycastle.asn1.x509.ExtensionsGenerator();
                reasons.addExtension(org.bouncycastle.asn1.x509.Extension.reasonCode,false,
                        org.bouncycastle.asn1.x509.CRLReason.lookup(reason));
                fields.add(new DERSequence(new DERSequence(new ASN1Encodable[]{
                        entry.getObjectAt(0),entry.getObjectAt(1),reasons.generate()})));
            } else {
                fields.add(tbs.getObjectAt(i));
            }
        }
        var extensions = new org.bouncycastle.asn1.x509.ExtensionsGenerator();
        var issuer = (java.security.cert.X509Certificate)chain.get(0);
        var authority = new org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils()
                .createAuthorityKeyIdentifier(issuer.getPublicKey());
        extensions.addExtension(org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier,false,authority);
        extensions.addExtension(org.bouncycastle.asn1.x509.Extension.cRLNumber,false,new ASN1Integer(number));
        if (base >= 0) {
            extensions.addExtension(org.bouncycastle.asn1.x509.Extension.deltaCRLIndicator,true,new ASN1Integer(base));
        }
        fields.add(new DERTaggedObject(true,0,extensions.generate()));
        return signList(list,new DERSequence(fields),2,chain);
    }

    static byte[] deltaEvidence(String[] fields, int id, List<Certificate> chain) throws Exception {
        int base = id == 13 ? 11 : id == 14 ? 8 : 10;
        int number = id == 14 ? 9 : id;
        boolean empty = id == 15 || id == 17;
        byte[] encoded = numbered(fields[empty ? 5 : 6],number,base,chain);
        if (id == 16) encoded[encoded.length - 1] ^= 1;
        return encoded;
    }

    static byte[] lifecycleBase(String[] fields, int id, List<Certificate> chain) throws Exception {
        boolean permanent = id == 23 || id == 26;
        int reason = permanent ? org.bouncycastle.asn1.x509.CRLReason.keyCompromise
                               : org.bouncycastle.asn1.x509.CRLReason.certificateHold;
        return numbered(fields[6],20,-1,chain,reason);
    }

    static byte[] lifecycleDelta(String[] fields, int id, List<Certificate> chain) throws Exception {
        if (id == 21 || id == 26) return numbered(fields[5],id,20,chain);
        byte[] result = numbered(fields[6],id,id == 24 ? 21 : 20,chain,
                org.bouncycastle.asn1.x509.CRLReason.removeFromCRL);
        if (id == 25) result[result.length - 1] ^= 1;
        return result;
    }

    private static byte[] signList(ASN1Sequence list, DERSequence updated, int scalar,
                                   List<Certificate> chain) throws Exception {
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
                worker.lists.remove(1);
                Files.write(tmp.resolve("base.crl"),numbered(fields[5],10,-1,worker.chain));
                worker.lists.add(tmp.resolve("base.crl").toUri().toURL());
                worker.lists.add(tmp.resolve("delta.crl").toUri().toURL());
                Properties invalid=new Properties();
                invalid.setProperty("USEDELTACRLS","not-a-boolean");
                try {
                    worker.init(1,1,invalid,null);
                    throw new IllegalStateException("Invalid delta setting accepted");
                } catch(org.signserver.common.SignServerException expected) {
                    if(!expected.getMessage().contains("USEDELTACRLS")) throw expected;
                }
                for(int id : new int[]{11,12,13,14,15,16,17}) {
                    boolean enabled=id!=11;
                    Properties config=new Properties();
                    if(enabled) config.setProperty("USEDELTACRLS","true");
                    worker.init(1,1,config,null);
                    if (id == 17) {
                        Files.write(tmp.resolve("base.crl"),numbered(fields[6],10,-1,worker.chain));
                    }
                    Files.write(tmp.resolve("delta.crl"),deltaEvidence(fields,id,worker.chain));
                    Validation verdict=worker.validate(target,config);
                    boolean revoked=id==12 || id==17;
                    if(id==16 && !verdict.getStatusMessage().contains("Cannot verify delta CRL"))
                        throw new IllegalStateException("Unexpected bad delta diagnostic: "+verdict.getStatusMessage());
                    if(verdict.getStatus()!=((revoked || id==16) ? Validation.Status.DONTVERIFY : Validation.Status.VALID) ||
                       verdict.getStatusMessage().contains("Certificate revocation after ")!=revoked)
                        throw new IllegalStateException("Delta " + id + ": " + verdict.getStatusMessage());
                }
                for (int id = 21; id <= 26; ++id) {
                    Files.write(tmp.resolve("base.crl"),lifecycleBase(fields,id,worker.chain));
                    Files.write(tmp.resolve("delta.crl"),lifecycleDelta(fields,id,worker.chain));
                    Properties config = new Properties();
                    config.setProperty("USEDELTACRLS","true");
                    worker.init(1,1,config,null);
                    Validation verdict = worker.validate(target,config);
                    String reason = switch(id) {
                        case 21,24 -> "certificateHold";
                        case 22 -> "Trust anchor";
                        case 23,26 -> "keyCompromise";
                        case 25 -> "Cannot verify delta CRL";
                        default -> throw new IllegalArgumentException();
                    };
                    Validation.Status expected = id == 22 ? Validation.Status.VALID : Validation.Status.DONTVERIFY;
                    if(verdict.getStatus()!=expected || !verdict.getStatusMessage().contains(reason))
                        throw new IllegalStateException("Profile "+profiles+" lifecycle "+id+": "+verdict.getStatusMessage());
                }
                ++profiles;
            }
            if(profiles != 20) throw new IllegalStateException("Incomplete profile inventory");
            System.out.println("SignServer CRLValidator: 40 valid, 20 revoked, 20 bad signatures rejected; 260 delta decisions and 20 invalid configurations");
        } finally {
            for(int id : new int[]{4,5,6,7,8}) Files.deleteIfExists(tmp.resolve(id + ".crl"));
            Files.deleteIfExists(tmp.resolve("base.crl"));
            Files.deleteIfExists(tmp.resolve("delta.crl"));
            Files.delete(tmp);
        }
    }
}