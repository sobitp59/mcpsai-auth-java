package in.aircwou.mcpsai.auth.core;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class McpHubValidatedTokenTest {

    @Test
    void buildsImmutableToken() {
        Instant expiry = Instant.now().plus(5, ChronoUnit.MINUTES);
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("sub-123")
                .email("alice@example.com")
                .tenantId("tenant-1")
                .platformRoles(List.of("admin", "user"))
                .apiRoles(List.of("tool-exec"))
                .expiry(expiry)
                .jti("jti-abc")
                .rawToken("eyJ...")
                .additionalClaims(Map.of("custom", "value"))
                .build();

        assertThat(token.getSubject()).isEqualTo("sub-123");
        assertThat(token.getEmail()).isEqualTo("alice@example.com");
        assertThat(token.getTenantId()).isEqualTo("tenant-1");
        assertThat(token.getPlatformRoles()).containsExactly("admin", "user");
        assertThat(token.getApiRoles()).containsExactly("tool-exec");
        assertThat(token.getExpiry()).isEqualTo(expiry);
        assertThat(token.getJti()).isEqualTo("jti-abc");
        assertThat(token.getRawToken()).isEqualTo("eyJ...");
        assertThat(token.getAdditionalClaims()).containsEntry("custom", "value");
    }

    @Test
    void collectionsAreUnmodifiable() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e").expiry(Instant.now()).rawToken("t")
                .platformRoles(List.of("a"))
                .build();

        assertThatThrownBy(() -> token.getPlatformRoles().add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> token.getApiRoles().add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> token.getAdditionalClaims().put("k", "v"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void toStringNeverIncludesRawToken() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e@x.com").expiry(Instant.now())
                .rawToken("super-secret-jwt-string")
                .build();

        assertThat(token.toString()).doesNotContain("super-secret-jwt-string");
        assertThat(token.toString()).contains("e@x.com");
    }

    @Test
    void isExpiredReturnsTrueForPastExpiry() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t")
                .expiry(Instant.now().minusSeconds(60))
                .build();

        assertThat(token.isExpired()).isTrue();
        assertThat(token.getRemainingLifetimeSeconds()).isZero();
    }

    @Test
    void isExpiredReturnsFalseForFutureExpiry() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t")
                .expiry(Instant.now().plusSeconds(300))
                .build();

        assertThat(token.isExpired()).isFalse();
        assertThat(token.getRemainingLifetimeSeconds()).isGreaterThan(0);
    }

    @Test
    void hasRoleChecksRoleInBothLists() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t").expiry(Instant.now())
                .platformRoles(List.of("admin"))
                .apiRoles(List.of("tool-exec"))
                .build();

        assertThat(token.hasRole("admin")).isTrue();
        assertThat(token.hasRole("tool-exec")).isTrue();
        assertThat(token.hasRole("unknown")).isFalse();
    }

    @Test
    void defaultsForOptionalFields() {
        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t").expiry(Instant.now())
                .build();

        assertThat(token.getTenantId()).isEmpty();
        assertThat(token.getJti()).isEmpty();
        assertThat(token.getPlatformRoles()).isEmpty();
        assertThat(token.getApiRoles()).isEmpty();
        assertThat(token.getAdditionalClaims()).isEmpty();
    }

    @Test
    void equalsAndHashCode() {
        Instant expiry = Instant.now();
        McpHubValidatedToken a = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t1").expiry(expiry).jti("j").build();
        McpHubValidatedToken b = McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t2").expiry(expiry).jti("j").build();

        assertThat(a).isEqualTo(b);
        assertThat(a.hashCode()).isEqualTo(b.hashCode());
    }
}
