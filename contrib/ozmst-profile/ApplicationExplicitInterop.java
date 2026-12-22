import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.operator.*;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.pkcs.*;
import org.bouncycastle.pkcs.jcajce.*;
import org.bouncycastle.util.encoders.Hex;

/** Exercises the BC operator APIs used by CA/signing applications with synthetic keys. */
public final class ApplicationExplicitInterop {
    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        CertificateFactory cf=CertificateFactory.getInstance("X.509","BC");
        int count=0;
        for(String line:Files.readAllLines(Paths.get(args[1]))) {
            String[] f=line.split("\\|");
            java.security.cert.X509Certificate cert=(java.security.cert.X509Certificate)cf.generateCertificate(
                new ByteArrayInputStream(Hex.decode(f[2])));
            SubjectPublicKeyInfo spki=SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded());
            byte[] scalar=new byte[32]; scalar[0]=3;
            PrivateKeyInfo pki=new PrivateKeyInfo(spki.getAlgorithm(),new DEROctetString(scalar));
            PrivateKey key=new PkixExplicitInterop.Converter().generatePrivate(pki);
            AlgorithmIdentifier algorithm=new AlgorithmIdentifier(new ASN1ObjectIdentifier(cert.getSigAlgOID()));
            java.security.Signature signing=java.security.Signature.getInstance(cert.getSigAlgOID(),"BC");
            signing.initSign(key);
            ContentSigner operator=new ContentSigner(){
                private final ByteArrayOutputStream data=new ByteArrayOutputStream();
                public AlgorithmIdentifier getAlgorithmIdentifier(){return algorithm;}
                public OutputStream getOutputStream(){return data;}
                public byte[] getSignature(){
                    try {signing.update(data.toByteArray()); return signing.sign();}
                    catch(GeneralSecurityException e){throw new IllegalStateException(e);}
                }
            };
            PKCS10CertificationRequest csr=new PKCS10CertificationRequestBuilder(
                new X500Name("CN=Public synthetic enrollment"),spki).build(operator);
            PublicKey publicKey=new JcaPKCS10CertificationRequest(csr).setProvider("BC").getPublicKey();
            if(!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(publicKey)))
                throw new IllegalStateException("CSR signature rejected");
            byte[] encoded=csr.getEncoded();
            encoded[encoded.length-1]^=1;
            if(new PKCS10CertificationRequest(encoded).isSignatureValid(
                new JcaContentVerifierProviderBuilder().setProvider("BC").build(publicKey)))
                throw new IllegalStateException("Invalid CSR accepted");
            count++;
        }
        if(count!=20)throw new IllegalStateException("Wrong inventory");
        System.out.println("BC application operator: 20 valid CSR enrollments and 20 tampered rejections");
    }
}
