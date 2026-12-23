import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;
public final class VerifyDeployment {
    public static void main(String[] args) throws Exception {
        BouncyCastleProvider provider=new BouncyCastleProvider();Security.addProvider(provider);
        String[] row=Files.readAllLines(Paths.get(args[0])).get(0).split("[|]");
        byte[] pinned=Hex.decode(row[2]),message=Files.readAllBytes(Paths.get(args[1]));
        X509Certificate leaf=(X509Certificate)CertificateFactory.getInstance("X.509",provider).generateCertificate(new ByteArrayInputStream(pinned));
        Signature verifier=Signature.getInstance(leaf.getSigAlgOID(),provider); verifier.initVerify(leaf.getPublicKey());verifier.update(message);
        if(!verifier.verify(Files.readAllBytes(Paths.get(args[2]))))throw new IllegalStateException("Plain signature verification failed");
        byte[] cms=Files.readAllBytes(Paths.get(args[3]));CMSSignedData data=new CMSSignedData(cms);
        if(!Arrays.equals(message,(byte[])data.getSignedContent().getContent())||data.getSignerInfos().size()!=1)throw new IllegalStateException("Wrong CMS content/signer count");
        SignerInformation info=data.getSignerInfos().getSigners().iterator().next();
        if(info.getSignedAttributes()==null || !info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(provider).build(leaf)))throw new IllegalStateException("CMS verification failed");
        Collection<X509CertificateHolder> matches=data.getCertificates().getMatches(info.getSID());
        if(matches.size()!=1 || !Arrays.equals(pinned,matches.iterator().next().getEncoded()))throw new IllegalStateException("CMS certificate differs from fixture");
        Files.write(Paths.get(args[4]),ContentInfo.getInstance(ASN1Primitive.fromByteArray(cms)).getEncoded("DER"));
        System.out.println("Deployed OZmSt raw signature and CMS signed attributes verified against pinned synthetic certificate");
    }
}