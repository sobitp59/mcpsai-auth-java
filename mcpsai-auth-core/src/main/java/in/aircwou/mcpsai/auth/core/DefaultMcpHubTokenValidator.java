package in.aircwou.mcpsai.auth.core;

import in.aircwou.mcpsai.auth.core.exception.TokenValidationException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.MalformedURLException;
import java.net.URL;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Default {@link McpHubTokenValidator} implementation using nimbus-jose-jwt.
 *
 * <p>Validates RS256-signed JWTs against a remote JWKS endpoint. Keys are cached
 * internally by nimbus's {@link RemoteJWKSet} with configurable TTL. This class
 * is thread-safe after construction.</p>
 *
 * <p>Created via {@link McpHubAuthConfig#buildValidator()}.</p>
 */
public final class DefaultMcpHubTokenValidator implements McpHubTokenValidator {

    private static final Logger log = LoggerFactory.getLogger(DefaultMcpHubTokenValidator.class);

    private final JWKSource<SecurityContext> jwkSource;
    private final String issuer;
    private final String audience;
    private final long clockSkewSeconds;
    private final String clientId;
    private final String tenantIdClaim;
    private final String issuerRealmFallback;
    private final AtomicBoolean audienceWarningLogged = new AtomicBoolean(false);
    private final AtomicBoolean typeHeaderWarningLogged = new AtomicBoolean(false);

    DefaultMcpHubTokenValidator(String jwksUrl, String issuer, String audience,
                                long clockSkewSeconds, long jwksCacheTtlSeconds,
                                String clientId, String tenantIdClaim) {
        this.issuer = issuer;
        this.audience = (audience != null && !audience.isBlank()) ? audience : null;
        this.clockSkewSeconds = clockSkewSeconds;
        this.clientId = clientId;
        this.tenantIdClaim = tenantIdClaim;
        this.issuerRealmFallback = extractRealmFromIssuer(issuer);

        try {
            DefaultResourceRetriever retriever = new DefaultResourceRetriever(
                    5000, 5000, 50 * 1024);
            this.jwkSource = new RemoteJWKSet<>(new URL(jwksUrl), retriever);
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("Invalid JWKS URL: " + jwksUrl, e);
        }
    }

    /**
     * Package-private constructor for testing with a custom JWK source.
     */
    DefaultMcpHubTokenValidator(JWKSource<SecurityContext> jwkSource, String issuer,
                                String audience, long clockSkewSeconds,
                                String clientId, String tenantIdClaim) {
        this.jwkSource = jwkSource;
        this.issuer = issuer;
        this.audience = (audience != null && !audience.isBlank()) ? audience : null;
        this.clockSkewSeconds = clockSkewSeconds;
        this.clientId = clientId;
        this.tenantIdClaim = tenantIdClaim;
        this.issuerRealmFallback = extractRealmFromIssuer(issuer);
    }

    @Override
    public McpHubValidatedToken validate(String rawToken) throws TokenValidationException {
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(rawToken);
        } catch (ParseException e) {
            throw new TokenValidationException("Failed to parse JWT: " + e.getMessage(), e);
        }

        // Check algorithm — RS256 only
        JWSAlgorithm alg = jwt.getHeader().getAlgorithm();
        if (!JWSAlgorithm.RS256.equals(alg)) {
            throw new TokenValidationException("Unsupported algorithm: " + alg
                    + ". Only RS256 is allowed.");
        }

        // Check typ header (RFC 9068)
        String typ = jwt.getHeader().getType() != null ? jwt.getHeader().getType().toString() : null;
        if (typ != null && !"at+jwt".equalsIgnoreCase(typ) && !"JWT".equalsIgnoreCase(typ)) {
            log.warn("Unexpected JWT type header: {}. Expected at+jwt or JWT.", typ);
        } else if (typ == null && typeHeaderWarningLogged.compareAndSet(false, true)) {
            log.debug("JWT missing typ header. RFC 9068 recommends at+jwt for access tokens.");
        }

        // Retrieve matching JWK
        List<JWK> keys;
        try {
            JWKMatcher matcher = new JWKMatcher.Builder()
                    .keyID(jwt.getHeader().getKeyID())
                    .build();
            keys = jwkSource.get(new JWKSelector(matcher), null);
        } catch (Exception e) {
            throw new TokenValidationException("Failed to retrieve JWKS keys: " + e.getMessage(), e);
        }

        if (keys == null || keys.isEmpty()) {
            throw new TokenValidationException("No matching JWK found for kid: "
                    + jwt.getHeader().getKeyID());
        }

        // Verify signature
        boolean verified = false;
        for (JWK key : keys) {
            try {
                if (key instanceof RSAKey rsaKey) {
                    JWSVerifier verifier = new RSASSAVerifier(rsaKey.toRSAPublicKey());
                    if (jwt.verify(verifier)) {
                        verified = true;
                        break;
                    }
                }
            } catch (JOSEException e) {
                throw new TokenValidationException("Signature verification failed: " + e.getMessage(), e);
            }
        }
        if (!verified) {
            throw new TokenValidationException("JWT signature verification failed");
        }

        // Parse claims
        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new TokenValidationException("Failed to parse JWT claims: " + e.getMessage(), e);
        }

        // Validate issuer — exact string match
        String tokenIssuer = claims.getIssuer();
        if (tokenIssuer == null || !tokenIssuer.equals(issuer)) {
            throw new TokenValidationException("Issuer mismatch: expected '" + issuer
                    + "', got '" + tokenIssuer + "'");
        }

        // Validate audience — only if configured
        if (this.audience != null) {
            List<String> aud = claims.getAudience();
            if (aud == null || !aud.contains(this.audience)) {
                throw new TokenValidationException("Audience mismatch: expected '" + this.audience
                        + "', got " + aud);
            }
        } else if (audienceWarningLogged.compareAndSet(false, true)) {
            log.debug("No audience configured; skipping audience validation.");
        }

        // Validate expiry with clock skew
        Date expTime = claims.getExpirationTime();
        if (expTime == null) {
            throw new TokenValidationException("Token missing exp claim");
        }
        Instant expiryInstant = expTime.toInstant();
        if (Instant.now().isAfter(expiryInstant.plusSeconds(clockSkewSeconds))) {
            throw new TokenValidationException("Token expired at " + expiryInstant);
        }

        // Validate nbf with clock skew (if present)
        Date nbfTime = claims.getNotBeforeTime();
        if (nbfTime != null) {
            Instant nbfInstant = nbfTime.toInstant();
            if (Instant.now().isBefore(nbfInstant.minusSeconds(clockSkewSeconds))) {
                throw new TokenValidationException("Token not yet valid, nbf=" + nbfInstant);
            }
        }

        // Extract required claims
        String sub = claims.getSubject();
        if (sub == null || sub.isBlank()) {
            throw new TokenValidationException("Token missing sub claim");
        }

        Object emailObj = claims.getClaim("email");
        if (emailObj == null || !(emailObj instanceof String email) || email.isBlank()) {
            throw new TokenValidationException("Token missing email claim");
        }

        // Extract optional claims
        String tenantId = extractTenantId(claims);
        List<String> platformRoles = extractPlatformRoles(claims);
        List<String> apiRoles = extractApiRoles(claims);
        String jti = claims.getJWTID();

        // Build additional claims map
        Map<String, Object> additionalClaims = new LinkedHashMap<>(claims.getClaims());

        return McpHubValidatedToken.builder()
                .subject(sub)
                .email(email)
                .tenantId(tenantId)
                .platformRoles(platformRoles)
                .apiRoles(apiRoles)
                .expiry(expiryInstant)
                .jti(jti)
                .rawToken(rawToken)
                .additionalClaims(additionalClaims)
                .build();
    }

    @SuppressWarnings("unchecked")
    private String extractTenantId(JWTClaimsSet claims) {
        Object tenantIdObj = claims.getClaim(tenantIdClaim);
        if (tenantIdObj instanceof String s && !s.isBlank()) {
            return s;
        }
        return issuerRealmFallback;
    }

    @SuppressWarnings("unchecked")
    private List<String> extractPlatformRoles(JWTClaimsSet claims) {
        try {
            Object realmAccess = claims.getClaim("realm_access");
            if (realmAccess instanceof Map<?, ?> map) {
                Object roles = map.get("roles");
                if (roles instanceof List<?> list) {
                    List<String> result = new ArrayList<>();
                    for (Object item : list) {
                        if (item instanceof String s) {
                            result.add(s);
                        }
                    }
                    return Collections.unmodifiableList(result);
                }
            }
        } catch (Exception e) {
            log.debug("Failed to extract realm_access.roles: {}", e.getMessage());
        }
        return List.of();
    }

    @SuppressWarnings("unchecked")
    private List<String> extractApiRoles(JWTClaimsSet claims) {
        if (clientId == null || clientId.isBlank()) {
            return List.of();
        }
        try {
            Object resourceAccess = claims.getClaim("resource_access");
            if (resourceAccess instanceof Map<?, ?> map) {
                Object clientAccess = map.get(clientId);
                if (clientAccess instanceof Map<?, ?> clientMap) {
                    Object roles = clientMap.get("roles");
                    if (roles instanceof List<?> list) {
                        List<String> result = new ArrayList<>();
                        for (Object item : list) {
                            if (item instanceof String s) {
                                result.add(s);
                            }
                        }
                        return Collections.unmodifiableList(result);
                    }
                }
            }
        } catch (Exception e) {
            log.debug("Failed to extract resource_access.{}.roles: {}", clientId, e.getMessage());
        }
        return List.of();
    }

    private static String extractRealmFromIssuer(String issuer) {
        if (issuer == null || issuer.isBlank()) return "";
        String trimmed = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        int lastSlash = trimmed.lastIndexOf('/');
        return lastSlash >= 0 ? trimmed.substring(lastSlash + 1) : trimmed;
    }
}
