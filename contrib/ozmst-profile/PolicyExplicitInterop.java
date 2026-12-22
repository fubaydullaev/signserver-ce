import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.*;
import org.bouncycastle.operator.*;
import org.bouncycastle.util.encoders.Hex;

/** Standard BC PKIX policy and CRL processing on synthetic explicit OZmst keys. */
public final class PolicyExplicitInterop {
    private static final ASN1ObjectIdentifier P1=new ASN1ObjectIdentifier("1.3.6.1.4.1.32473.1");
    private static final ASN1ObjectIdentifier P2=new ASN1ObjectIdentifier("1.3.6.1.4.1.32473.2");
    private static final ASN1ObjectIdentifier ANY=new ASN1ObjectIdentifier("2.5.29.32.0");
    private static final Date AT=Date.from(java.time.Instant.parse("2026-12-22T00:00:00Z"));
    private static final Date BEFORE=Date.from(java.time.Instant.parse("2026-12-01T00:00:00Z"));
    private static final Date AFTER=Date.from(java.time.Instant.parse("2027-12-01T00:00:00Z"));
    private static CertificateFactory factory;
    private static int good,bad;
    private static boolean export;
    private static X509Certificate cert(byte[] bytes) throws Exception {
        return (X509Certificate)factory.generateCertificate(new ByteArrayInputStream(bytes));
    }
    private static X509CRL crl(byte[] bytes) throws Exception {
        return (X509CRL)factory.generateCRL(new ByteArrayInputStream(bytes));
    }
    private static X500Name subject(X509Certificate cert) {
        return X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
    }
    private static SubjectPublicKeyInfo spki(X509Certificate cert) {
        return SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded());
    }
    private static ContentSigner signer(X509Certificate cert,int d) throws Exception {
        byte[] scalar=new byte[32]; scalar[0]=(byte)d;
        PrivateKeyInfo pki=new PrivateKeyInfo(spki(cert).getAlgorithm(),new DEROctetString(scalar));
        PrivateKey key=new PkixExplicitInterop.Converter().generatePrivate(pki);
        AlgorithmIdentifier alg=new AlgorithmIdentifier(new ASN1ObjectIdentifier(cert.getSigAlgOID()));
        Signature signature=Signature.getInstance(cert.getSigAlgOID(),"BC");
        signature.initSign(key);
        return new ContentSigner() {
            final ByteArrayOutputStream data=new ByteArrayOutputStream();
            public AlgorithmIdentifier getAlgorithmIdentifier(){return alg;}
            public OutputStream getOutputStream(){return data;}
            public byte[] getSignature(){
                try{signature.update(data.toByteArray());return signature.sign();}
                catch(GeneralSecurityException ex){throw new IllegalStateException(ex);}
            }
        };
    }
    private static X509Certificate makeCA(X509Certificate root,X509Certificate oldCA,
            boolean mapping, boolean constraints,boolean nameConstraints,boolean inhibitAny) throws Exception {
        X509v3CertificateBuilder b=new X509v3CertificateBuilder(subject(root),oldCA.getSerialNumber(),
            BEFORE,AFTER,subject(oldCA),spki(oldCA));
        b.addExtension(Extension.basicConstraints,true,new BasicConstraints(0));
        b.addExtension(Extension.keyUsage,true,new KeyUsage(KeyUsage.keyCertSign|KeyUsage.cRLSign));
        b.addExtension(Extension.certificatePolicies,false,new CertificatePolicies(new PolicyInformation(P1)));
        if(mapping)b.addExtension(Extension.policyMappings,true,new PolicyMappings(
            CertPolicyId.getInstance(P1),CertPolicyId.getInstance(P2)));
        if(constraints)b.addExtension(Extension.policyConstraints,true,new PolicyConstraints(BigInteger.ZERO,null));
        if(inhibitAny)b.addExtension(Extension.inhibitAnyPolicy,true,new ASN1Integer(0));
        if(nameConstraints)b.addExtension(Extension.nameConstraints,true,new NameConstraints(
            new GeneralSubtree[]{new GeneralSubtree(new GeneralName(GeneralName.dNSName,"example.test"))},
            new GeneralSubtree[]{new GeneralSubtree(new GeneralName(GeneralName.dNSName,"blocked.example.test"))}));
        return cert(b.build(signer(root,1)).getEncoded());
    }
    private static X509Certificate leaf(X509Certificate ca,X509Certificate old,ASN1ObjectIdentifier policy,
            String dns,KeyPurposeId purpose) throws Exception {
        X509v3CertificateBuilder b=new X509v3CertificateBuilder(subject(ca),old.getSerialNumber(),
            BEFORE,AFTER,subject(old),spki(old));
        b.addExtension(Extension.basicConstraints,true,new BasicConstraints(false));
        b.addExtension(Extension.keyUsage,true,new KeyUsage(KeyUsage.digitalSignature));
        if(policy!=null)b.addExtension(Extension.certificatePolicies,false,new CertificatePolicies(new PolicyInformation(policy)));
        if(dns!=null)b.addExtension(Extension.subjectAlternativeName,false,new GeneralNames(new GeneralName(GeneralName.dNSName,dns)));
        if(purpose!=null)b.addExtension(Extension.extendedKeyUsage,false,new ExtendedKeyUsage(purpose));
        return cert(b.build(signer(ca,2)).getEncoded());
    }
    private static void expect(String label,boolean expected,X509Certificate root,X509Certificate ca,
            X509Certificate leaf,boolean explicit,boolean mappingInhibited,boolean anyInhibited,
            Collection<?> crls,boolean deltas) throws Exception {
        if(export){
            List<String> record=new ArrayList<>();
            Collections.addAll(record,label,Boolean.toString(expected),Boolean.toString(explicit),
                Boolean.toString(mappingInhibited),Boolean.toString(anyInhibited),Boolean.toString(crls!=null),
                Boolean.toString(deltas),Hex.toHexString(root.getEncoded()),Hex.toHexString(ca.getEncoded()),Hex.toHexString(leaf.getEncoded()));
            if(crls!=null)for(Object object:crls){
                if(object instanceof X509Certificate)record.add("C:"+Hex.toHexString(((X509Certificate)object).getEncoded()));
                else record.add("R:"+Hex.toHexString(((X509CRL)object).getEncoded()));
            }
            System.out.println(String.join("|",record));
        }
        try{
            PkixPolicyValidator.validate(Arrays.asList(leaf,ca),Collections.singleton(new TrustAnchor(root,null)),
                AT,Collections.singleton(P1.getId()),explicit,mappingInhibited,anyInhibited,crls!=null,
                deltas,crls==null?Collections.emptyList():crls,null);
            if(!expected)throw new IllegalStateException(label+" accepted");
            good++;
        }catch(CertPathValidatorException ex){
            if(expected)throw new IllegalStateException(label+" failed: "+ex.getMessage(),ex);
            bad++;
        }
    }
    private static X509CRL numbered(X509Certificate issuer,int scalar,int number,Integer base,
                                    BigInteger serial,Integer reason) throws Exception {
        X509v2CRLBuilder b=new X509v2CRLBuilder(subject(issuer),Date.from(java.time.Instant.parse("2026-12-21T00:00:00Z")));
        b.setNextUpdate(Date.from(java.time.Instant.parse("2026-12-31T00:00:00Z")));
        b.addExtension(Extension.cRLNumber,false,new CRLNumber(BigInteger.valueOf(number)));
        b.addExtension(Extension.authorityKeyIdentifier,false,new AuthorityKeyIdentifier(spki(issuer)));
        if(base!=null)b.addExtension(Extension.deltaCRLIndicator,true,new CRLNumber(BigInteger.valueOf(base)));
        if(number==10 && base==null)b.addExtension(Extension.freshestCRL,false,new CRLDistPoint(new DistributionPoint[]{
            new DistributionPoint(new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier,
                "https://example.test/synthetic-delta.crl"))),null,null)}));
        if(serial!=null)b.addCRLEntry(serial,BEFORE,reason);
        return crl(b.build(signer(issuer,scalar)).getEncoded());
    }
    private static X509CRL indirect(X509Certificate issuer,BigInteger serial,boolean ownIssuer) throws Exception {
        X509v2CRLBuilder b=new X509v2CRLBuilder(subject(issuer),Date.from(java.time.Instant.parse("2026-12-21T00:00:00Z")));
        b.setNextUpdate(Date.from(java.time.Instant.parse("2026-12-31T00:00:00Z")));
        b.addExtension(Extension.cRLNumber,false,new CRLNumber(BigInteger.valueOf(12)));
        b.addExtension(Extension.authorityKeyIdentifier,false,new AuthorityKeyIdentifier(spki(issuer)));
        b.addExtension(Extension.issuingDistributionPoint,true,new IssuingDistributionPoint(null,false,false,null,true,false));
        GeneralNames names=new GeneralNames(new GeneralName(ownIssuer?subject(issuer):new X500Name("CN=Other synthetic issuer")));
        ExtensionsGenerator extensions=new ExtensionsGenerator();
        extensions.addExtension(Extension.certificateIssuer,true,names);
        extensions.addExtension(Extension.reasonCode,false,org.bouncycastle.asn1.x509.CRLReason.lookup(1));
        b.addCRLEntry(serial,BEFORE,extensions.generate());
        return crl(b.build(signer(issuer,2)).getEncoded());
    }
    private static X509Certificate crlSigner(X509Certificate root,X509Certificate old) throws Exception {
        X509v3CertificateBuilder b=new X509v3CertificateBuilder(subject(root),old.getSerialNumber(),
            BEFORE,AFTER,subject(old),spki(old));
        b.addExtension(Extension.basicConstraints,true,new BasicConstraints(false));
        b.addExtension(Extension.keyUsage,true,new KeyUsage(KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier,false,new SubjectKeyIdentifier(new AuthorityKeyIdentifier(spki(old)).getKeyIdentifier()));
        b.addExtension(Extension.certificatePolicies,false,new CertificatePolicies(new PolicyInformation(P1)));
        return cert(b.build(signer(root,1)).getEncoded());
    }
    private static X509Certificate delegatedLeaf(X509Certificate ca,X509Certificate old,X509Certificate delegate) throws Exception {
        X509v3CertificateBuilder b=new X509v3CertificateBuilder(subject(ca),old.getSerialNumber(),
            BEFORE,AFTER,subject(old),spki(old));
        b.addExtension(Extension.basicConstraints,true,new BasicConstraints(false));
        b.addExtension(Extension.certificatePolicies,false,new CertificatePolicies(new PolicyInformation(P1)));
        b.addExtension(Extension.subjectAlternativeName,false,new GeneralNames(new GeneralName(GeneralName.dNSName,"service.example.test")));
        b.addExtension(Extension.cRLDistributionPoints,false,new CRLDistPoint(new DistributionPoint[]{
            new DistributionPoint(null,null,new GeneralNames(new GeneralName(subject(delegate))))}));
        return cert(b.build(signer(ca,2)).getEncoded());
    }
    private static X509CRL delegatedCRL(X509Certificate delegate,X509Certificate ca,BigInteger serial,boolean revoked) throws Exception {
        X509v2CRLBuilder b=new X509v2CRLBuilder(subject(delegate),Date.from(java.time.Instant.parse("2026-12-21T00:00:00Z")));
        b.setNextUpdate(Date.from(java.time.Instant.parse("2026-12-31T00:00:00Z")));
        b.addExtension(Extension.cRLNumber,false,new CRLNumber(BigInteger.valueOf(13)));
        b.addExtension(Extension.authorityKeyIdentifier,false,new AuthorityKeyIdentifier(spki(delegate)));
        b.addExtension(Extension.issuingDistributionPoint,true,new IssuingDistributionPoint(null,false,false,null,true,false));
        if(revoked){
            ExtensionsGenerator extensions=new ExtensionsGenerator();
            extensions.addExtension(Extension.certificateIssuer,true,new GeneralNames(new GeneralName(subject(ca))));
            extensions.addExtension(Extension.reasonCode,false,org.bouncycastle.asn1.x509.CRLReason.lookup(1));
            b.addCRLEntry(serial,BEFORE,extensions.generate());
        }
        return crl(b.build(signer(delegate,4)).getEncoded());
    }
    public static void main(String[] args) throws Exception {
        export=args.length==3 && "--export".equals(args[2]);
        PkixExplicitInterop.install(args[0]);
        factory=CertificateFactory.getInstance("X.509","BC");
        for(String line:Files.readAllLines(Paths.get(args[1]))){
            String[] f=line.split("\\|");
            X509Certificate root=cert(Hex.decode(f[0])),oldCA=cert(Hex.decode(f[1])),oldLeaf=cert(Hex.decode(f[2]));
            X509Certificate ca=makeCA(root,oldCA,false,true,true,false);
            X509Certificate valid=leaf(ca,oldLeaf,P1,"service.example.test",KeyPurposeId.id_kp_emailProtection);
            expect("explicit permitted",true,root,ca,valid,true,false,false,null,false);
            expect("missing policy",false,root,ca,leaf(ca,oldLeaf,null,"service.example.test",null),false,false,false,null,false);
            expect("excluded DNS",false,root,ca,leaf(ca,oldLeaf,P1,"blocked.example.test",null),true,false,false,null,false);
            expect("outside DNS",false,root,ca,leaf(ca,oldLeaf,P1,"other.test",null),true,false,false,null,false);
            X509Certificate mappedCA=makeCA(root,oldCA,true,false,false,false);
            X509Certificate mappedLeaf=leaf(mappedCA,oldLeaf,P2,null,null);
            expect("policy mapping",true,root,mappedCA,mappedLeaf,true,false,false,null,false);
            expect("inhibited mapping",false,root,mappedCA,mappedLeaf,true,true,false,null,false);
            X509Certificate anyCA=makeCA(root,oldCA,false,false,false,false);
            X509Certificate anyLeaf=leaf(anyCA,oldLeaf,ANY,null,null);
            expect("anyPolicy",true,root,anyCA,anyLeaf,true,false,false,null,false);
            X509Certificate inhibited=makeCA(root,oldCA,false,false,false,true);
            expect("inhibitAnyPolicy extension",false,root,inhibited,leaf(inhibited,oldLeaf,ANY,null,null),true,false,false,null,false);
            X509CertSelector selector=new X509CertSelector();
            selector.setExtendedKeyUsage(Collections.singleton(KeyPurposeId.id_kp_emailProtection.getId()));
            if(!selector.match(valid))throw new IllegalStateException("Valid EKU rejected");
            good++;
            selector.setExtendedKeyUsage(Collections.singleton(KeyPurposeId.id_kp_codeSigning.getId()));
            if(selector.match(valid))throw new IllegalStateException("Wrong EKU accepted");
            bad++;
            X509CRL rootCRL=numbered(root,1,1,null,null,null);
            X509CRL base=numbered(ca,2,10,null,null,null);
            X509CRL delta=numbered(ca,2,11,10,valid.getSerialNumber(),1);
            expect("complete CRL",true,root,ca,valid,true,false,false,Arrays.asList(rootCRL,base),true);
            expect("revoked by delta",false,root,ca,valid,true,false,false,Arrays.asList(rootCRL,base,delta),true);
            expect("indirect other issuer serial",true,root,ca,valid,true,false,false,Arrays.asList(rootCRL,indirect(ca,valid.getSerialNumber(),false)),false);
            expect("indirect own issuer serial",false,root,ca,valid,true,false,false,Arrays.asList(rootCRL,indirect(ca,valid.getSerialNumber(),true)),false);
            X509Certificate delegate=crlSigner(root,cert(Hex.decode(f[3])));
            X509Certificate delegated=delegatedLeaf(ca,oldLeaf,delegate);
            expect("delegated indirect valid",true,root,ca,delegated,true,false,false,Arrays.asList(rootCRL,delegate,delegatedCRL(delegate,ca,delegated.getSerialNumber(),false)),false);
            expect("delegated indirect revoked",false,root,ca,delegated,true,false,false,Arrays.asList(rootCRL,delegate,delegatedCRL(delegate,ca,delegated.getSerialNumber(),true)),false);
        }
        if(good!=140||bad!=180)throw new IllegalStateException("Unexpected inventory: "+good+"/"+bad);
        System.out.println("Standard BC PKIX policies and CRLs: "+good+" accepted and "+bad+" rejected");
    }
}
