import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import com.sun.net.httpserver.HttpServer;
import java.nio.file.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.*;
import org.bouncycastle.util.encoders.Hex;
import org.signserver.validationservice.server.CRLValidator;
import org.signserver.validationservice.common.Validation;

/** Exercises SignServer worker routing and HTTP retrieval on an ephemeral loopback port. */
public final class WorkerCrlInterop {
    private final List<Certificate> chain = new ArrayList<>();
    private final org.signserver.validationservice.server.ValidationServiceWorker worker =
        new org.signserver.validationservice.server.ValidationServiceWorker();

    private void configure(String base) throws Exception {
        var config = new org.signserver.common.WorkerConfig();
        Properties props = config.getProperties();
        props.setProperty("NAME","SyntheticValidation");
        props.setProperty("VAL1.CLASSPATH",CRLValidator.class.getName());
        StringBuilder pem = new StringBuilder();
        for(Certificate cert : chain) {
            pem.append("-----BEGIN CERTIFICATE-----\n")
               .append(Base64.getMimeEncoder().encodeToString(cert.getEncoded()))
               .append("\n-----END CERTIFICATE-----\n");
        }
        props.setProperty("VAL1.ISSUER1.CERTCHAIN",pem.toString());
        props.setProperty("VAL1.ISSUER1.CRLPATHS",base + "/root.crl," + base + "/leaf.crl");
        worker.init(7011,config,null,null);
    }

    private Validation run(Certificate target) throws Exception {
        var request = new org.signserver.common.data.CertificateValidationRequest(target,null);
        var response = (org.signserver.common.data.CertificateValidationResponse)worker.processData(request,null);
        return response.getValidation();
    }

    public static void main(String[] args) throws Exception {
        PkixExplicitInterop.install(args[0]);
        CertificateFactory factory = CertificateFactory.getInstance("X.509","BC");
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        Map<String,byte[]> records = new ConcurrentHashMap<>();
        AtomicInteger requests = new AtomicInteger();
        http.createContext("/", exchange -> {
            try {
                byte[] data = records.get(exchange.getRequestURI().getPath());
                if(data == null || !"GET".equals(exchange.getRequestMethod())) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                requests.incrementAndGet();
                exchange.getResponseHeaders().set("Content-Type","application/pkix-crl");
                exchange.getResponseHeaders().set("Cache-Control","no-store");
                exchange.sendResponseHeaders(200, data.length);
                exchange.getResponseBody().write(data);
            } finally {
                exchange.close();
            }
        });
        http.start();
        String base = "http://127.0.0.1:" + http.getAddress().getPort();
        int profiles = 0;
        try {
            for(String line : Files.readAllLines(Paths.get(args[1]))) {
                String[] fields = line.split("\\|");
                WorkerCrlInterop worker = new WorkerCrlInterop();
                for(int id : new int[]{1,0}) worker.chain.add(factory.generateCertificate(new ByteArrayInputStream(Hex.decode(fields[id]))));
                Certificate target = factory.generateCertificate(new ByteArrayInputStream(Hex.decode(fields[3])));
                for(int id : new int[]{4,5,6,7,8}) {
                    String file = "/" + profiles + (id == 4 ? "/root.crl" : "/leaf.crl");
                    byte[] encoded = ServerCrlInterop.evidence(fields[id >= 7 ? 5 : id], id == 4 ? 1 : 2, worker.chain);
                    if(id == 7) encoded[encoded.length - 1] ^= 1;
                    records.put(file, encoded);
                    if(id == 4) {
                        worker.configure(base + "/" + profiles);
                        continue;
                    }
                    int before = requests.get();
                    Validation result = worker.run(target);
                    if(requests.get() != before + 2) throw new IllegalStateException("Expected two HTTP fetches");
                    if(id == 7 && !result.getStatusMessage().contains("Cannot verify CRL"))
                        throw new IllegalStateException(result.getStatusMessage());
                    boolean good = id == 5 || id == 8;
                    Validation.Status expected = good ? Validation.Status.VALID : Validation.Status.DONTVERIFY;
                    boolean revoked = result.getStatusMessage().contains("Certificate revocation after ");
                    if(result.getStatus() != expected || revoked != (id == 6)) {
                        throw new IllegalStateException("Profile " + profiles + " list " + id + ": " + result.getStatusMessage());
                    }
                }
                records.clear();
                ++profiles;
            }
            if(profiles != 20) throw new IllegalStateException("Incomplete profile inventory");
            System.out.println("SignServer worker: 40 valid, 20 revoked, 20 invalid signatures, HTTP GETs: " + requests.get());
        } finally {
            http.stop(0);
        }
    }
}