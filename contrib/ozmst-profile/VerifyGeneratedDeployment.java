import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;
public final class VerifyGeneratedDeployment {
    private static void check(boolean condition,String message){if(!condition)throw new IllegalStateException(message);}
    public static void main(String[] args) throws Exception {
        Path work=Paths.get(args[0]);
        BouncyCastleProvider provider=new BouncyCastleProvider();Security.addProvider(provider);
        JcaPKCS10CertificationRequest csr;
        try(PemReader reader=new PemReader(Files.newBufferedReader(work.resolve("ozmst-generated.csr")))) {
            csr=new JcaPKCS10CertificationRequest(reader.readPemObject().getContent()).setProvider(provider);
        }
        PublicKey publicKey=csr.getPublicKey();
        check(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(provider).build(publicKey)),"CSR signature invalid");
        CertificateFactory cf=CertificateFactory.getInstance("X.509",provider);
        X509Certificate leaf,ca;
        try(InputStream in=Files.newInputStream(work.resolve("ozmst-generated-issued.pem"))){leaf=(X509Certificate)cf.generateCertificate(in);}
        try(InputStream in=Files.newInputStream(work.resolve("ozmst-management-ca.pem"))){ca=(X509Certificate)cf.generateCertificate(in);}
        check(Arrays.equals(publicKey.getEncoded(),leaf.getPublicKey().getEncoded()),"Issued certificate public key differs from generated CSR");
        leaf.verify(ca.getPublicKey(),provider);ca.verify(ca.getPublicKey(),provider);
        PKIXParameters policy=new PKIXParameters(Collections.singleton(new TrustAnchor(ca,null)));
        policy.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX",provider).validate(cf.generateCertPath(Collections.singletonList(leaf)),policy);
        byte[] message=Files.readAllBytes(work.resolve("ozmst-generated-message.txt"));
        byte[] raw=Files.readAllBytes(work.resolve("ozmst-generated.sig"));
        String oid=csr.getSignatureAlgorithm().getAlgorithm().getId();
        Signature verifier=Signature.getInstance(oid,provider);verifier.initVerify(publicKey);verifier.update(message);
        check(verifier.verify(raw),"Generated worker plain signature invalid");
        verifier.update(message);verifier.update((byte)1);check(!verifier.verify(raw),"Tampered plain signature accepted");
        byte[] cms=Files.readAllBytes(work.resolve("ozmst-generated.cms"));CMSSignedData data=new CMSSignedData(cms);
        check(data.getSignerInfos().size()==1 && Arrays.equals(message,(byte[])data.getSignedContent().getContent()),"Unexpected CMS content");
        SignerInformation info=data.getSignerInfos().getSigners().iterator().next();
        check(info.getSignedAttributes()!=null && info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(provider).build(leaf)),"Generated CMS invalid");
        Collection<X509CertificateHolder> matches=data.getCertificates().getMatches(info.getSID());
        check(matches.size()==1 && Arrays.equals(leaf.getEncoded(),matches.iterator().next().getEncoded()),"CMS signer certificate differs from issued certificate");
        Files.write(work.resolve("ozmst-generated-der.cms"),ContentInfo.getInstance(ASN1Primitive.fromByteArray(cms)).getEncoded("DER"));
        System.out.println("Generated CSR verified, issued certificate matches key and validates to ManagementCA, plain and CMS signatures verified");
    }
}