package in.aircwou.mcpsai.auth.test;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * Embedded lightweight HTTP server serving test JWKS keys.
 *
 * <p>Uses JDK's built-in {@code com.sun.net.httpserver.HttpServer} to avoid external
 * dependencies. Binds to a random available port on localhost.</p>
 *
 * <p>Usage:</p>
 * <pre>{@code
 * try (McpHubTestJwksServer server = new McpHubTestJwksServer().start()) {
 *     McpHubAuthConfig config = McpHubAuthConfig.builder(server.getJwksUrl(), server.getIssuer())
 *         .build();
 *     // ... use config
 * }
 * }</pre>
 */
public final class McpHubTestJwksServer implements AutoCloseable {

    private final HttpServer server;
    private final int port;
    private final McpHubTestKeyPair keyPair;

    public McpHubTestJwksServer() throws IOException {
        this(McpHubTestKeyPair.getInstance());
    }

    public McpHubTestJwksServer(McpHubTestKeyPair keyPair) throws IOException {
        this.keyPair = keyPair;
        this.server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        this.port = server.getAddress().getPort();

        server.createContext("/jwks", exchange -> {
            String json = keyPair.getJwkSetJson();
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.setExecutor(null);
    }

    /** Start the server. Returns {@code this} for fluent use. */
    public McpHubTestJwksServer start() {
        server.start();
        return this;
    }

    /** URL to the JWKS endpoint (e.g. {@code http://localhost:12345/jwks}). */
    public String getJwksUrl() {
        return "http://localhost:" + port + "/jwks";
    }

    /** A test issuer URL derived from the server port. */
    public String getIssuer() {
        return "http://localhost:" + port + "/realms/test";
    }

    /** The server port. */
    public int getPort() {
        return port;
    }

    /** The keypair used by this server. */
    public McpHubTestKeyPair getKeyPair() {
        return keyPair;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
