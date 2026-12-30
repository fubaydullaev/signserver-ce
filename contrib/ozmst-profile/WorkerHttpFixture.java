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
        boolean deltas = args.length == 4 && "--delta".equals(args[3]);
        boolean partitions = args.length == 4 && "--reasons".equals(args[3]);
        boolean rollover = partitions || (args.length == 4 && "--rollover".equals(args[3]));
        List<String> rows = Files.readAllLines(Paths.get(args[1]));
        if(rows.size() != 20) throw new IllegalArgumentException("Expected 20 profiles");
        Properties props = new Properties();
        for(int index = 0; index < rows.size(); ++index) {
            int worker = 7011 + index;
            String name = "SyntheticValidation" + worker;
            String url = "http://127.0.0.1:17861/" + worker + "/";
            Path folder = Files.createDirectory(dir.resolve(Integer.toString(worker)));
            String[] f = rows.get(index).split("\\|");
            List<Certificate> chain = new ArrayList<>();
            StringBuilder pem = new StringBuilder();
            for(int i : rollover ? new int[]{0} : new int[]{1,0}) {
                byte[] der = Hex.decode(f[i]);
                chain.add(factory.generateCertificate(new ByteArrayInputStream(der)));
                pem.append("-----BEGIN CERTIFICATE-----\n")
                   .append(Base64.getMimeEncoder().encodeToString(der))
                   .append("\n-----END CERTIFICATE-----\n");
            }
            if (rollover) {
                List<Certificate> signers = new ArrayList<>();
                signers.add(factory.generateCertificate(new ByteArrayInputStream(Hex.decode(f[1]))));
                signers.add(chain.get(0));
                for (int id : new int[]{3,4,5,6,7,8,9,10,11,12,13,14,15,17,18,19,26,35,36}) {
                    Files.write(folder.resolve(id+".crl"),ServerCrlInterop.rolloverList(f,id,signers));
                }
            } else {
                for(int id : new int[]{4,5,6,7}) {
                    byte[] encoded = ServerCrlInterop.evidence(f[id == 7 ? 5 : id], id == 4 ? 1 : 2, chain);
                    if(id == 7) encoded[encoded.length-1] ^= 1;
                    Files.write(folder.resolve(id + ".crl"),encoded);
                }
                if(deltas) {
                    Files.write(folder.resolve("base.crl"),ServerCrlInterop.numbered(f[5],10,-1,chain));
                    for (int id = 21; id <= 26; ++id) {
                        Files.write(folder.resolve("base-" + id + ".crl"), ServerCrlInterop.lifecycleBase(f,id,chain));
                        Files.write(folder.resolve(id + ".crl"), ServerCrlInterop.lifecycleDelta(f,id,chain));
                    }
                    for (int id : new int[]{11,13,14,15,16}) {
                        Files.write(folder.resolve(id + ".crl"),ServerCrlInterop.deltaEvidence(f,id,chain));
                    }
                }
            }
            String key = "WORKER" + worker + ".";
            props.setProperty(key+"NAME",name);
            props.setProperty(key+"TYPE","PROCESSABLE");
            props.setProperty(key+"AUTHTYPE","NOAUTH");
            props.setProperty(key+"IMPLEMENTATION_CLASS","org.signserver.validationservice.server.ValidationServiceWorker");
            props.setProperty(key+"VAL1.CLASSPATH","org.signserver.validationservice.server.CRLValidator");
            props.setProperty(key+"VAL1.ISSUER1.CERTCHAIN",pem.toString());
            props.setProperty(key+"VAL1.ISSUER1.CRLPATHS",url + "root.crl," + url + "leaf.crl");
            if(deltas) {
                props.setProperty(key+"VAL1.USEDELTACRLS","true");
                props.setProperty(key+"VAL1.ISSUER1.CRLPATHS",url+"root.crl,"+url+"base.crl,"+url+"delta.crl");
            }
            if (rollover) {
                props.setProperty(key+"VAL1.USEDELTACRLS","true");
                props.setProperty(key+"VAL1.ISSUER1.CRLSIGNERCERT",Base64.getEncoder().encodeToString(Hex.decode(f[1])));
            }
            if (partitions) {
                props.setProperty(key+"VAL1.ISSUER1.CRLPATHS",url+"root.crl,"+url+"leaf.crl,"+url+"delta.crl");
            }
            String body = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body>"
                + "<v:isValid xmlns:v='gen.ws.validationservice.protocol.signserver.org'>"
                + "<serviceName>" + name + "</serviceName><base64Cert>"
                + Base64.getEncoder().encodeToString(Hex.decode(f[rollover ? 2 : 3]))
                + "</base64Cert></v:isValid></s:Body></s:Envelope>";
            Files.writeString(folder.resolve("validate.xml"),body);
        }
        try(OutputStream out=Files.newOutputStream(dir.resolve("worker.properties"))) {
            props.store(out,"Synthetic validation only");
        }
    }
}
