package org.signserver.module.cmssigner;

import java.io.IOException;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.Certificate;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.RuntimeOperatorException;
import org.signserver.server.cesecore.certificates.util.AlgorithmConstants;

/** Verify the bytes actually signed before handing a signature to the response or CMS encoder. */
final class OzmstSignerBinding {
    private OzmstSignerBinding() {}

    private static Signature verifier(String algorithm, Certificate certificate, PublicKey fallback)
            throws GeneralSecurityException {
        String oid = algorithm.regionMatches(true, 0, "OID.", 0, 4) ? algorithm.substring(4) : algorithm;
        if (!oid.startsWith(AlgorithmConstants.OZMST2_SIGNATURE_OID_PREFIX)) {
            return null;
        }
        PublicKey pinned = certificate == null ? fallback : certificate.getPublicKey();
        if (pinned == null) {
            throw new SignatureException("Missing OZmSt verification key");
        }
        Signature check = Signature.getInstance(oid, "BC");
        check.initVerify(pinned);
        return check;
    }

    static byte[] verify(String algorithm, Certificate cert, PublicKey fallback, byte[] data, byte[] signature)
            throws SignatureException {
        try {
            Signature check = verifier(algorithm, cert, fallback);
            if (check != null) {
                check.update(data);
                if (!check.verify(signature)) {
                    throw new SignatureException("OZmSt signing key mismatch");
                }
            }
            return signature;
        } catch (GeneralSecurityException e) {
            throw new SignatureException("OZmSt signature verification failed", e);
        }
    }

    static ContentSigner bind(ContentSigner signer, Certificate cert, PublicKey fallback)
            throws OperatorCreationException {
        final Signature check;
        try {
            check = verifier(signer.getAlgorithmIdentifier().getAlgorithm().getId(), cert, fallback);
        } catch (GeneralSecurityException e) {
            throw new OperatorCreationException("Cannot initialize OZmSt verifier", e);
        }
        if (check == null) {
            return signer;
        }
        return new ContentSigner() {
            private final OutputStream target = signer.getOutputStream();
            private final OutputStream stream = new OutputStream() {
                @Override
                public void write(int value) throws IOException {
                    try {
                        check.update((byte)value);
                    } catch (SignatureException e) {
                        throw new IOException(e);
                    }
                    target.write(value);
                }

                @Override
                public void write(byte[] data, int offset, int length) throws IOException {
                    try {
                        check.update(data, offset, length);
                    } catch (SignatureException e) {
                        throw new IOException(e);
                    }
                    target.write(data, offset, length);
                }

                @Override
                public void flush() throws IOException {
                    target.flush();
                }

                @Override
                public void close() throws IOException {
                    target.close();
                }
            };

            @Override
            public AlgorithmIdentifier getAlgorithmIdentifier() {
                return signer.getAlgorithmIdentifier();
            }

            @Override
            public OutputStream getOutputStream() {
                return stream;
            }

            @Override
            public byte[] getSignature() {
                byte[] result = signer.getSignature();
                try {
                    if (!check.verify(result)) {
                        throw new RuntimeOperatorException("OZmSt signing key mismatch");
                    }
                    return result;
                } catch (SignatureException e) {
                    throw new RuntimeOperatorException("OZmSt signature verification failed", e);
                }
            }
        };
    }
}
