import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.digests.OZMST285Algorithm2Digest;
import org.bouncycastle.crypto.engines.GOST28147Engine;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.OZMST286Algorithm2Signer;
import org.bouncycastle.jcajce.provider.util.AsymmetricKeyInfoConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;

/** Process-local synthetic profile bridge; never register these OIDs in deployment. */
public final class PkixExplicitInterop {
    private static final String KEY="1.2.860.3.15.2.1.2.1";
    private static final String HASH="1.2.860.3.15.2.3.2.1.1";
    private static final String SIG="1.2.860.3.15.2.1.2.2.2";
    private static final Map<String,ECDomainParameters> DOMAINS=new HashMap<>();
    private static final String TEST_SIGNATURE="OZMST-SYNTHETIC-EXPLICIT";
    private static final byte[] TABLE=GOST28147Engine.getSBox("D-A");

    private static void check(boolean ok,String reason) {
        if(!ok) throw new IllegalStateException(reason);
    }

    private static BigInteger little(byte[] bytes) {
        byte[] reversed=bytes.clone();
        for(int i=0;i<reversed.length/2;i++) {
            byte x=reversed[i];reversed[i]=reversed[reversed.length-1-i];reversed[reversed.length-1-i]=x;
        }
        return new BigInteger(1,reversed);
    }

    private static ECDomainParameters domain(ASN1Sequence params) throws IOException {
        if(params.size()!=2 || !HASH.equals(ASN1ObjectIdentifier.getInstance(params.getObjectAt(1)).getId()))
            throw new IOException("Unknown synthetic hash parameters");
        ECDomainParameters domain=DOMAINS.get(ASN1ObjectIdentifier.getInstance(params.getObjectAt(0)).getId());
        if(domain==null) throw new IOException("Unknown synthetic curve parameters");
        return domain;
    }

    public static final class TestPublic implements PublicKey {
        final ECPublicKeyParameters parameters;
        final byte[] encoded;
        TestPublic(ECPublicKeyParameters p,byte[] e){parameters=p;encoded=e;}
        public String getAlgorithm(){return "OZMST-SYNTHETIC";}
        public String getFormat(){return "X.509";}
        public byte[] getEncoded(){return encoded.clone();}
    }
    public static final class TestPrivate implements PrivateKey {
        final ECPrivateKeyParameters parameters;
        final byte[] encoded;
        TestPrivate(ECPrivateKeyParameters p,byte[] e){parameters=p;encoded=e;}
        public String getAlgorithm(){return "OZMST-SYNTHETIC";}
        public String getFormat(){return "PKCS#8";}
        public byte[] getEncoded(){return encoded.clone();}
    }
    public static final class Converter implements AsymmetricKeyInfoConverter {
        public PublicKey generatePublic(SubjectPublicKeyInfo info) throws IOException {
            if(!KEY.equals(info.getAlgorithm().getAlgorithm().getId()))throw new IOException("Unexpected key OID");
            ECDomainParameters domain=domain(ASN1Sequence.getInstance(info.getAlgorithm().getParameters()));
            byte[] raw=ASN1OctetString.getInstance(info.parsePublicKey()).getOctets();
            if(raw.length!=64)throw new IOException("Invalid explicit public key");
            return new TestPublic(new ECPublicKeyParameters(domain.getCurve().createPoint(
                little(Arrays.copyOfRange(raw,0,32)),little(Arrays.copyOfRange(raw,32,64))),domain),info.getEncoded());
        }
        public PrivateKey generatePrivate(PrivateKeyInfo info) throws IOException {
            ECDomainParameters domain=domain(ASN1Sequence.getInstance(info.getPrivateKeyAlgorithm().getParameters()));
            if(!KEY.equals(info.getPrivateKeyAlgorithm().getAlgorithm().getId()))throw new IOException("Unexpected key OID");
            byte[] raw=ASN1OctetString.getInstance(info.parsePrivateKey()).getOctets();
            if(raw.length!=32)throw new IOException("Invalid explicit private key");
            return new TestPrivate(new ECPrivateKeyParameters(little(raw),domain),info.getEncoded());
        }
    }
    public static final class TestKeyFactory extends KeyFactorySpi {
        protected PublicKey engineGeneratePublic(KeySpec spec) throws InvalidKeySpecException {
            try {
                return new Converter().generatePublic(SubjectPublicKeyInfo.getInstance(((X509EncodedKeySpec)spec).getEncoded()));
            } catch(Exception ex){throw new InvalidKeySpecException(ex);}
        }
        protected PrivateKey engineGeneratePrivate(KeySpec spec) throws InvalidKeySpecException {
            try {
                return new Converter().generatePrivate(PrivateKeyInfo.getInstance(((PKCS8EncodedKeySpec)spec).getEncoded()));
            } catch(Exception ex){throw new InvalidKeySpecException(ex);}
        }
        protected <T extends KeySpec> T engineGetKeySpec(Key key,Class<T> type) throws InvalidKeySpecException {
            if(key instanceof TestPublic && type==X509EncodedKeySpec.class)return type.cast(new X509EncodedKeySpec(key.getEncoded()));
            if(key instanceof TestPrivate && type==PKCS8EncodedKeySpec.class)return type.cast(new PKCS8EncodedKeySpec(key.getEncoded()));
            throw new InvalidKeySpecException("Unsupported test key spec");
        }
        protected Key engineTranslateKey(Key key) throws InvalidKeyException {
            if(key instanceof TestPublic||key instanceof TestPrivate)return key;
            throw new InvalidKeyException("Unknown test key");
        }
    }
    public static final class TestSignature extends SignatureSpi {
        private OZMST285Algorithm2Digest digest;
        private OZMST286Algorithm2Signer signer;
        protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
            if(!(key instanceof TestPublic))throw new InvalidKeyException("Expected explicit test key");
            digest=new OZMST285Algorithm2Digest(TABLE);
            signer=new OZMST286Algorithm2Signer();
            signer.init(false,((TestPublic)key).parameters);
        }
        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if(!(key instanceof TestPrivate))throw new InvalidKeyException("Expected explicit test private key");
            digest=new OZMST285Algorithm2Digest(TABLE);
            signer=new OZMST286Algorithm2Signer();
            signer.init(true,((TestPrivate)key).parameters);
        }
        protected void engineUpdate(byte b){digest.update(b);}
        protected void engineUpdate(byte[] data,int off,int len){digest.update(data,off,len);}
        private byte[] hash(){byte[] result=new byte[32];digest.doFinal(result,0);return result;}
        protected byte[] engineSign(){
            BigInteger[] rs=signer.generateSignature(hash());
            byte[] result=new byte[64];
            System.arraycopy(BigIntegers.asUnsignedByteArray(32,rs[1]),0,result,0,32);
            System.arraycopy(BigIntegers.asUnsignedByteArray(32,rs[0]),0,result,32,32);
            return result;
        }
        protected boolean engineVerify(byte[] value){
            return value.length==64&&signer.verifySignature(hash(),new BigInteger(1,Arrays.copyOfRange(value,32,64)),
                     new BigInteger(1,Arrays.copyOfRange(value,0,32)));
        }
        @Deprecated protected void engineSetParameter(String n,Object v){throw new UnsupportedOperationException();}
        @Deprecated protected Object engineGetParameter(String n){throw new UnsupportedOperationException();}
    }
    static void install(String cases) throws Exception {
        for(String line:Files.readAllLines(Paths.get(cases))) {
            String[] f=line.split("\\|");
            int i=Integer.parseInt(f[0])/9+1;
            BigInteger[] v=new BigInteger[7];for(int j=0;j<7;j++)v[j]=new BigInteger(f[j+2],16);
            ECCurve curve=new ECCurve.Fp(v[0],v[1],v[2],v[3],v[4]);
            DOMAINS.putIfAbsent(KEY+"."+i,new ECDomainParameters(curve,curve.createPoint(v[5],v[6]),v[3],v[4]));
        }
        BouncyCastleProvider provider=new BouncyCastleProvider();
        provider.addKeyInfoConverter(new ASN1ObjectIdentifier(KEY),new Converter());
        provider.addAlgorithm("KeyFactory."+KEY,TestKeyFactory.class.getName());
        provider.addAlgorithm("Signature."+TEST_SIGNATURE,TestSignature.class.getName());
        for(int i=2;i<=5;i++)provider.addAlgorithm("Alg.Alias.Signature."+SIG+"."+i,TEST_SIGNATURE);
        Security.addProvider(provider);
    }
    private static java.security.cert.X509Certificate cert(CertificateFactory factory, String data) throws Exception {
        return (java.security.cert.X509Certificate)factory.generateCertificate(new java.io.ByteArrayInputStream(Hex.decode(data)));
    }
    private static X509CRL crl(CertificateFactory factory,String data) throws Exception {
        return (X509CRL)factory.generateCRL(new java.io.ByteArrayInputStream(Hex.decode(data)));
    }
    private static void validate(CertificateFactory factory,X509Certificate root,
        X509Certificate ca,X509Certificate leaf,X509CRL rootCRL,X509CRL caCRL) throws Exception {
        PKIXParameters params=new PKIXParameters(Collections.singleton(new TrustAnchor(root,null)));
        params.setDate(Date.from(java.time.Instant.parse("2026-12-22T00:00:00Z"))); // 2026-12-22 UTC test time
        params.setRevocationEnabled(true);
        params.addCertStore(CertStore.getInstance("Collection",new CollectionCertStoreParameters(
            Arrays.asList(root,ca,leaf,rootCRL,caCRL))));
        CertPath path=factory.generateCertPath(Arrays.asList(leaf,ca));
        CertPathValidator.getInstance("PKIX","BC").validate(path,params);
    }
    public static void main(String[] args) throws Exception {
        install(args[0]);
        CertificateFactory factory=CertificateFactory.getInstance("X.509","BC");
        int good=0,revoked=0;
        for(String line:Files.readAllLines(Paths.get(args[1]))) {
            String[] f=line.split("\\|");
            X509Certificate root=cert(factory,f[0]),ca=cert(factory,f[1]),
                one=cert(factory,f[2]),two=cert(factory,f[3]);
            X509CRL rootCRL=crl(factory,f[4]),valid=crl(factory,f[5]),bad=crl(factory,f[6]);
            validate(factory,root,ca,one,rootCRL,valid);
            validate(factory,root,ca,two,rootCRL,valid);
            good+=2;
            try {validate(factory,root,ca,two,rootCRL,bad);throw new IllegalStateException("Revoked signer accepted");}
            catch(CertPathValidatorException expected){revoked++;}
        }
        check(good==40&&revoked==20,"Wrong test inventory");
        System.out.println("BC PKIX: "+good+" good paths and "+revoked+" revoked rejections");
    }
}
