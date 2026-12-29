import java.net.InetSocketAddress;
import java.nio.file.*;
import com.sun.net.httpserver.HttpServer;

/** Loopback fixture for the isolated ValidationWS deployment. */
public final class SyntheticCrlHttp {
    public static void main(String[] args) throws Exception {
        Path directory = Paths.get(args[0]);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 17861), 0);
        server.createContext("/", exchange -> {
            try {
                String path = exchange.getRequestURI().getPath();
                if(!"GET".equals(exchange.getRequestMethod()) ||
                   !("/root.crl".equals(path) || "/leaf.crl".equals(path))) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                byte[] data = Files.readAllBytes(directory.resolve(path.substring(1)));
                exchange.getResponseHeaders().set("Cache-Control","no-store");
                exchange.getResponseHeaders().set("Content-Type","application/pkix-crl");
                exchange.sendResponseHeaders(200, data.length);
                exchange.getResponseBody().write(data);
                System.out.println(path);
            } finally {
                exchange.close();
            }
        });
        server.start();
        System.out.println("Ready");
    }
}
