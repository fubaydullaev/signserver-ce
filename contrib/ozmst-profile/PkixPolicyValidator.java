import java.security.InvalidAlgorithmParameterException;
import java.security.cert.*;
import java.util.*;
import org.bouncycastle.jcajce.PKIXExtendedParameters;

/** Explicit trust, policy and revocation adapter for applications using a configured BC provider. */
public final class PkixPolicyValidator {
    private PkixPolicyValidator() {}

    public static PKIXCertPathValidatorResult validate(
            List<X509Certificate> leafFirstPath, Set<TrustAnchor> trust,
            Date validationTime, Set<String> initialPolicies, boolean explicitPolicy,
            boolean inhibitMapping, boolean inhibitAnyPolicy, boolean revocation,
            boolean useDeltaCRLs, Collection<?> availableCertificatesAndCRLs,
            X509CertSelector target) throws java.security.GeneralSecurityException {
        Objects.requireNonNull(validationTime,"explicit validation time");
        if(leafFirstPath.isEmpty() || trust.isEmpty())
            throw new InvalidAlgorithmParameterException("A path and independent trust anchors are required");
        if(useDeltaCRLs && !revocation)
            throw new InvalidAlgorithmParameterException("Delta CRLs require revocation checking");
        PKIXParameters params=new PKIXParameters(trust);
        params.setDate(validationTime);
        params.setInitialPolicies(initialPolicies);
        params.setExplicitPolicyRequired(explicitPolicy);
        params.setPolicyMappingInhibited(inhibitMapping);
        params.setAnyPolicyInhibited(inhibitAnyPolicy);
        params.setRevocationEnabled(revocation);
        if(target != null)params.setTargetCertConstraints(target);
        params.addCertStore(CertStore.getInstance("Collection",
                new CollectionCertStoreParameters(availableCertificatesAndCRLs)));
        PKIXExtendedParameters extended=new PKIXExtendedParameters.Builder(params)
                .setUseDeltasEnabled(useDeltaCRLs).build();
        CertPath path=CertificateFactory.getInstance("X.509","BC").generateCertPath(leafFirstPath);
        return (PKIXCertPathValidatorResult)CertPathValidator.getInstance("PKIX","BC").validate(path,extended);
    }
}
