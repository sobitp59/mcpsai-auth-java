package in.aircwou.mcpsai.auth.core;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class McpHubUserTest {

    @Test
    void ofWithIdAndEmail() {
        McpHubUser user = McpHubUser.of("user-1", "alice@example.com");

        assertThat(user.getId()).isEqualTo("user-1");
        assertThat(user.getEmail()).isEqualTo("alice@example.com");
        assertThat(user.getAttributes()).isEmpty();
    }

    @Test
    void ofWithAttributes() {
        McpHubUser user = McpHubUser.of("user-1", "alice@example.com",
                Map.of("department", "engineering"));

        assertThat(user.getAttributes()).containsEntry("department", "engineering");
    }

    @Test
    void attributesAreDefensivelyCopied() {
        var attrs = new java.util.HashMap<String, Object>();
        attrs.put("key", "value");
        McpHubUser user = McpHubUser.of("1", "e@x.com", attrs);

        attrs.put("key2", "value2");
        assertThat(user.getAttributes()).doesNotContainKey("key2");
    }

    @Test
    void attributesAreUnmodifiable() {
        McpHubUser user = McpHubUser.of("1", "e@x.com", Map.of("k", "v"));

        assertThatThrownBy(() -> user.getAttributes().put("new", "val"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void equalsAndHashCode() {
        McpHubUser a = McpHubUser.of("1", "a@x.com");
        McpHubUser b = McpHubUser.of("1", "a@x.com");

        assertThat(a).isEqualTo(b);
        assertThat(a.hashCode()).isEqualTo(b.hashCode());
    }

    @Test
    void toStringContainsIdAndEmail() {
        McpHubUser user = McpHubUser.of("user-1", "alice@example.com");
        assertThat(user.toString()).contains("user-1").contains("alice@example.com");
    }
}
