import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

/** Exercises the standard BC CMS operator path on explicit synthetic profiles. */
public final class CmsExplicitInterop {
    private static final String HASH="1.2.860.3.15.2.3.2";
    private static final String HASH_PARAM=HASH+".1.1";
    private static final String SIGNATURE="1.2.860.3.15.2.1.2.2.2.";
    private static DigestCalculator digest(AlgorithmIdentifier id) throws OperatorCreationException {
        if(!HASH.equals(id.getAlgorithm().getId()) ||
           !HASH_PARAM.equals(ASN1ObjectIdentifier.getInstance(id.getParameters()).getId()))
            throw new OperatorCreationException("Unexpected synthetic digest profile");
        return new DigestCalculator() {
            final ByteArrayOutputStream data=new ByteArrayOutputStream();
            public AlgorithmIdentifier getAlgorithmIdentifier(){return id;}
            public OutputStream getOutputStream(){return data;}
            public byte[] getDigest(){
                byte[] input=data.toByteArray(), out=new byte[32];
                OZMST285Algorithm2Digest hash=new OZMST285Algorithm2Digest(GOST28147Engine.getSBox("D-A"));
                hash.update(input,0,input.length); hash.doFinal(out,0); return out;
            }
        };
    }
    private static int verify(CMSSignedData cms) throws Exception {
        if(cms.getCertificates().getMatches(null).size()!=4 || cms.getCRLs().getMatches(null).size()!=2)
            throw new IllegalStateException("Wrong embedded object inventory");
        int count=0;
        for(SignerInformation signer:cms.getSignerInfos().getSigners()) {
            Collection<X509CertificateHolder> certs=cms.getCertificates().getMatches(signer.getSID());
            if(certs.size()!=1)throw new IllegalStateException("Missing or ambiguous signer");
            X509CertificateHolder cert=certs.iterator().next();
            java.security.PublicKey key=new PkixExplicitInterop.Converter().generatePublic(cert.getSubjectPublicKeyInfo());
            ContentVerifierProvider verifier=new JcaContentVerifierProviderBuilder().setProvider("BC").build(key);
            SignerInformationVerifier explicit=new SignerInformationVerifier((d,s)->{
                String sig=s.getAlgorithm().getId();
                if(!HASH.equals(d.getAlgorithm().getId()) || !sig.matches(SIGNATURE.replace(".","\\.")+"[2-5]"))
                    throw new IllegalArgumentException("Unrecognized explicit signature profile");
                return sig;
            },name->new AlgorithmIdentifier(new ASN1ObjectIdentifier(name)),verifier,CmsExplicitInterop::digest);
            if(!signer.verify(explicit))throw new IllegalStateException("CMS signature rejected");
            count++;
        }
        if(count!=2)throw new IllegalStateException("Wrong signer count");
        return count;
    }
    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        int count=0,rejected=0;
        for(String line:Files.readAllLines(Paths.get(args[1]))) {
            String[] f=line.split("\\|");
            byte[] attached=Hex.decode(f[0]),detached=Hex.decode(f[1]),content=Hex.decode(f[2]);
            count+=verify(new CMSSignedData(attached));
            count+=verify(new CMSSignedData(new CMSProcessableByteArray(content),detached));
            content[0]^=1;
            try {verify(new CMSSignedData(new CMSProcessableByteArray(content),detached));}
            catch(CMSException ex){rejected++;}
        }
        if(count!=80 || rejected!=20)throw new IllegalStateException("Wrong CMS result inventory");
        System.out.println("BC CMS operator: 80 signer validations and 20 changed-content rejections");
    }
}
