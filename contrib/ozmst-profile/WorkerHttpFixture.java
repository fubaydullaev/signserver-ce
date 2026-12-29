import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import org.bouncycastle.util.encoders.Hex;

public class WorkerHttpFixture {
    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        var factory = CertificateFactory.getInstance("X.509","BC");
        Path dir = Paths.get(args[2]);
        String[] f = Files.readAllLines(Paths.get(args[1])).get(0).split("\\|");
        List<Certificate> chain = new ArrayList<>();
        StringBuilder pem = new StringBuilder();
        for(int i : new int[]{1,0}) {
            byte[] der = Hex.decode(f[i]);
            chain.add(factory.generateCertificate(new ByteArrayInputStream(der)));
            pem.append("-----BEGIN CERTIFICATE-----\n")
               .append(Base64.getMimeEncoder().encodeToString(der))
               .append("\n-----END CERTIFICATE-----\n");
        }
        for(int id : new int[]{4,5,6,7}) {
            byte[] encoded = ServerCrlInterop.evidence(f[id == 7 ? 5 : id], id == 4 ? 1 : 2, chain);
            if(id == 7) encoded[encoded.length-1] ^= 1;
            Files.write(dir.resolve(id + ".crl"),encoded);
        }
        Properties props = new Properties();
        String key = "WORKER7011.";
        props.setProperty(key+"NAME","SyntheticValidation");
        props.setProperty(key+"TYPE","PROCESSABLE");
        props.setProperty(key+"AUTHTYPE","NOAUTH");
        props.setProperty(key+"IMPLEMENTATION_CLASS","org.signserver.validationservice.server.ValidationServiceWorker");
        props.setProperty(key+"VAL1.CLASSPATH","org.signserver.validationservice.server.CRLValidator");
        props.setProperty(key+"VAL1.ISSUER1.CERTCHAIN",pem.toString());
        props.setProperty(key+"VAL1.ISSUER1.CRLPATHS","http://127.0.0.1:17861/root.crl,http://127.0.0.1:17861/leaf.crl");
        try(OutputStream out=Files.newOutputStream(dir.resolve("worker.properties"))) {
            props.store(out,"Synthetic validation only");
        }
        String body = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body>"
            + "<v:isValid xmlns:v='gen.ws.validationservice.protocol.signserver.org'>"
            + "<serviceName>SyntheticValidation</serviceName><base64Cert>"
            + Base64.getEncoder().encodeToString(Hex.decode(f[3]))
            + "</base64Cert></v:isValid></s:Body></s:Envelope>";
        Files.writeString(dir.resolve("validate.xml"),body);
    }
}
