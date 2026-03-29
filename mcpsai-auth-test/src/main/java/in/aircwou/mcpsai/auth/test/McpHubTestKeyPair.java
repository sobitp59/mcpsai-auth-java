package in.aircwou.mcpsai.auth.test;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

/**
 * Holds a test RSA keypair for signing test JWTs and serving via a test JWKS endpoint.
 *
 * <p>A singleton instance is available via {@link #getInstance()} for convenience.
 * The keypair is generated once at class load time.</p>
 */
public final class McpHubTestKeyPair {

    private static final McpHubTestKeyPair INSTANCE;

    static {
        try {
            INSTANCE = new McpHubTestKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private final RSAPublicKey publicKey;
    private final RSAPrivateKey privateKey;
    private final RSAKey jwk;

    /**
     * Create a new keypair. For most uses, prefer {@link #getInstance()}.
     */
    public McpHubTestKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();
        this.publicKey = (RSAPublicKey) pair.getPublic();
        this.privateKey = (RSAPrivateKey) pair.getPrivate();
        this.jwk = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID("test-key-" + UUID.randomUUID().toString().substring(0, 8))
                .build();
    }

    /** Returns the shared singleton instance. */
    public static McpHubTestKeyPair getInstance() {
        return INSTANCE;
    }

    public RSAPublicKey getPublicKey() {
        return publicKey;
    }

    public RSAPrivateKey getPrivateKey() {
        return privateKey;
    }

    /** nimbus JWK representation with key ID. */
    public RSAKey getJwk() {
        return jwk;
    }

    /** JWK Set containing the public key only (for JWKS endpoint). */
    public JWKSet getJwkSet() {
        return new JWKSet(jwk.toPublicJWK());
    }

    /** JSON string of the JWK Set (public key only). */
    public String getJwkSetJson() {
        return getJwkSet().toString();
    }
}
