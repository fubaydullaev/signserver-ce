import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;

/** Local test issuer for a fresh worker CSR. Only public data is exported. */
public final class WorkerBindingCertificate {
    private static final String KEY="1.2.860.3.15.2.1.2.1";
    private static final String SIG="1.2.860.3.15.2.1.2.2.2.2";

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        Path dir=Path.of(args[0]);
        JcaPKCS10CertificationRequest csr;
        try(var reader=new PemReader(Files.newBufferedReader(dir.resolve("original.csr")))) {
            csr=new JcaPKCS10CertificationRequest(reader.readPemObject().getContent()).setProvider("BC");
        }
        var pinned=csr.getPublicKey();
        if(!SIG.equals(csr.getSignatureAlgorithm().getAlgorithm().getId()) ||
           !csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(pinned)))
            throw new SignatureException("Unexpected synthetic CSR");
        if(args.length==2) {
            byte[] message=Files.readAllBytes(dir.resolve("message.txt"));
            var verifier=Signature.getInstance(SIG,"BC");
            verifier.initVerify(pinned);
            verifier.update(message);
            if(!verifier.verify(Files.readAllBytes(dir.resolve(args[1]+"-plain.bin"))))
                throw new SignatureException("Invalid plain response");
            var cms=new CMSSignedData(Files.readAllBytes(dir.resolve(args[1]+"-cms.bin")));
            if(cms.getSignerInfos().size()!=1 || cms.getSignedContent()==null ||
               !java.util.Arrays.equals(message,(byte[])cms.getSignedContent().getContent()))
                throw new SignatureException("Unexpected CMS structure");
            var info=cms.getSignerInfos().getSigners().iterator().next();
            if(!info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(pinned)))
                throw new SignatureException("Invalid CMS response");
            System.out.println(args[1]+" plain and CMS verified with original CSR key");
            return;
        }
        var generator=KeyPairGenerator.getInstance(KEY,"BC");
        generator.initialize(new ECGenParameterSpec(KEY+".1"));
        var issuer=generator.generateKeyPair();
        var name=new X500Name("CN=Public Synthetic Signing Test CA");
        var start=new Date(System.currentTimeMillis()-3600000L);
        var end=new Date(System.currentTimeMillis()+86400000L);
        var builder=new JcaContentSignerBuilder(SIG).setProvider("BC");
        var converter=new JcaX509CertificateConverter().setProvider("BC");
        var root=converter.getCertificate(new JcaX509v3CertificateBuilder(name,BigInteger.ONE,start,end,name,issuer.getPublic())
            .addExtension(Extension.basicConstraints,true,new BasicConstraints(true))
            .addExtension(Extension.keyUsage,true,new KeyUsage(KeyUsage.keyCertSign|KeyUsage.cRLSign))
            .build(builder.build(issuer.getPrivate())));
        var leaf=converter.getCertificate(new JcaX509v3CertificateBuilder(name,BigInteger.TWO,start,end,csr.getSubject(),pinned)
            .addExtension(Extension.basicConstraints,true,new BasicConstraints(false))
            .addExtension(Extension.keyUsage,true,new KeyUsage(KeyUsage.digitalSignature))
            .build(builder.build(issuer.getPrivate())));
        leaf.verify(root.getPublicKey(),"BC");
        try(var writer=new JcaPEMWriter(Files.newBufferedWriter(dir.resolve("chain.pem")))) {
            writer.writeObject(leaf);
            writer.writeObject(root);
        }
        Files.writeString(dir.resolve("message.txt"),"Public worker binding test");
    }
}
