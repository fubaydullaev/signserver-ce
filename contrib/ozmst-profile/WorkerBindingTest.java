package org.signserver.module.cmssigner;

import java.io.OutputStream;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Date;
import java.io.ByteArrayOutputStream;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataStreamGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import java.math.BigInteger;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.RuntimeOperatorException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Two disposable signing keys, one certificate and one explicit synthetic profile. */
public final class WorkerBindingTest {
    private static final String KEY="1.2.860.3.15.2.1.2.1";
    private static final String SIG="1.2.860.3.15.2.1.2.2.2.2";
    private static final byte[] DATA={1,2,3,4,5,6};

    private static ContentSigner signer(KeyPair pair) throws Exception {
        return new JcaContentSignerBuilder(SIG).setProvider("BC").build(pair.getPrivate());
    }

    private static byte[] sign(ContentSigner signer) throws Exception {
        try(OutputStream out=signer.getOutputStream()) {
            out.write(DATA[0]);
            out.write(DATA,1,DATA.length-1);
        }
        return signer.getSignature();
    }

    private static void cms(KeyPair pair, X509Certificate cert, boolean direct, boolean valid) throws Exception {
        CMSSignedDataStreamGenerator gen=new CMSSignedDataStreamGenerator();
        var builder=new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                .setProvider("BC").build()).setDirectSignature(direct);
        gen.addSignerInfoGenerator(builder.build(OzmstSignerBinding.bind(signer(pair),cert,null),cert));
        ByteArrayOutputStream encoded=new ByteArrayOutputStream();
        try(OutputStream stream=gen.open(encoded,true)) {
            stream.write(DATA);
        } catch(RuntimeOperatorException e) {
            if(valid || !e.getMessage().contains("signing key mismatch")) throw e;
            return;
        }
        if(!valid) throw new AssertionError("CMS returned a replacement signature");
        var cms=new CMSSignedData(encoded.toByteArray());
        var info=cms.getSignerInfos().getSigners().iterator().next();
        if((info.getSignedAttributes()==null)!=direct ||
           !info.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert.getPublicKey())))
            throw new AssertionError("Invalid CMS output");
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator gen=KeyPairGenerator.getInstance(KEY,"BC");
        gen.initialize(new ECGenParameterSpec(KEY+".1"));
        KeyPair original=gen.generateKeyPair(), replacement=gen.generateKeyPair();
        if(Arrays.equals(original.getPublic().getEncoded(),replacement.getPublic().getEncoded()))
            throw new AssertionError("Expected different key pairs");
        X500Name name=new X500Name("CN=Public synthetic binding");
        X509Certificate cert=new JcaX509CertificateConverter().setProvider("BC").getCertificate(
            new JcaX509v3CertificateBuilder(name,BigInteger.ONE,new Date(0),new Date(2208988800000L),
                name,original.getPublic()).build(signer(original)));
        cert.verify(original.getPublic(),"BC");
        for(KeyPair current : new KeyPair[]{original,replacement,original}) {
            boolean valid = current == original;
            cms(current,cert,false,valid);
            cms(current,cert,true,valid);
            byte[] raw=sign(signer(current));
            try {
                OzmstSignerBinding.verify(SIG,cert,current.getPublic(),DATA,raw);
                if(!valid) throw new AssertionError("Replacement passed direct verification");
            } catch(SignatureException rejected) {
                if(valid) throw rejected;
            }
            try {
                byte[] result=sign(OzmstSignerBinding.bind(signer(current),cert,current.getPublic()));
                if(!valid) throw new AssertionError("Replacement passed streamed verification");
                OzmstSignerBinding.verify(SIG,null,original.getPublic(),DATA,result);
            } catch(RuntimeOperatorException rejected) {
                if(valid) throw rejected;
            }
        }
        var rsa=KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        var legacy=new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC")
                .build(rsa.generateKeyPair().getPrivate());
        if(OzmstSignerBinding.bind(legacy,null,null)!=legacy)
            throw new AssertionError("Unexpected non-profile signer wrapping");
        try {
            OzmstSignerBinding.bind(signer(original),null,null);
            throw new AssertionError("Allowed missing verification key");
        } catch(org.bouncycastle.operator.OperatorCreationException expected) {
            if(!(expected.getCause() instanceof SignatureException)) throw expected;
        }
        byte[] changed=DATA.clone();
        changed[0]^=1;
        byte[] good=sign(signer(original));
        try {
            OzmstSignerBinding.verify(SIG,cert,null,changed,good);
            throw new AssertionError("Wrong payload accepted");
        } catch(SignatureException expected) {
            // The returned bytes must match the exact request.
        }
        System.out.println("Direct, streamed, attributed and direct CMS, changed payload, missing key and RSA checks passed");
    }
}
