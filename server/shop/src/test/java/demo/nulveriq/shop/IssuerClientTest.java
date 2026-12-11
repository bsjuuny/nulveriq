package demo.nulveriq.shop;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class IssuerClientTest {
    /** The issuer must not see a request for each zero-knowledge check, or it learns when people prove their age. */
    @Test
    void asksForTheZeroKnowledgeKeyOnlyOnce() throws Exception {
        var asked = new AtomicInteger();
        var issuer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer.createContext("/api/zk/public-key", exchange -> {
            asked.incrementAndGet();
            byte[] body = "{\"publicKey\":\"k\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        issuer.start();
        try {
            var client = new IssuerClient("http://127.0.0.1:" + issuer.getAddress().getPort());
            assertEquals("k", client.zkPublicKey());
            assertEquals("k", client.zkPublicKey());
            assertEquals(1, asked.get());
        } finally {
            issuer.stop(0);
        }
    }
}
