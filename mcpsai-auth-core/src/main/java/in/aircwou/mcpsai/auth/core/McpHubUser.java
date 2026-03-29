package in.aircwou.mcpsai.auth.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Represents a user resolved from the tenant's local database.
 *
 * <p>Tenants may implement this interface on their own entity class (e.g. a JPA
 * {@code @Entity}) or use the static factories for simple cases.</p>
 */
public interface McpHubUser {

    /** Unique user identifier in the tenant application. */
    String getId();

    /** User email address. */
    String getEmail();

    /** Additional attributes (e.g. display name, department). Empty map by default. */
    default Map<String, Object> getAttributes() {
        return Map.of();
    }

    /**
     * Create a simple user with no additional attributes.
     *
     * @param id    user ID
     * @param email user email
     * @return a new {@code McpHubUser} instance
     */
    static McpHubUser of(String id, String email) {
        return new DefaultMcpHubUser(id, email, Map.of());
    }

    /**
     * Create a user with additional attributes.
     *
     * @param id         user ID
     * @param email      user email
     * @param attributes additional attributes (defensively copied)
     * @return a new {@code McpHubUser} instance
     */
    static McpHubUser of(String id, String email, Map<String, Object> attributes) {
        return new DefaultMcpHubUser(id, email,
                Collections.unmodifiableMap(new LinkedHashMap<>(attributes)));
    }
}

/**
 * Package-private default implementation.
 */
final class DefaultMcpHubUser implements McpHubUser {

    private final String id;
    private final String email;
    private final Map<String, Object> attributes;

    DefaultMcpHubUser(String id, String email, Map<String, Object> attributes) {
        this.id = Objects.requireNonNull(id, "id");
        this.email = Objects.requireNonNull(email, "email");
        this.attributes = Objects.requireNonNull(attributes, "attributes");
    }

    @Override
    public String getId() {
        return id;
    }

    @Override
    public String getEmail() {
        return email;
    }

    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DefaultMcpHubUser that)) return false;
        return id.equals(that.id) && email.equals(that.email);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, email);
    }

    @Override
    public String toString() {
        return "McpHubUser{id='" + id + "', email='" + email + "'}";
    }
}
