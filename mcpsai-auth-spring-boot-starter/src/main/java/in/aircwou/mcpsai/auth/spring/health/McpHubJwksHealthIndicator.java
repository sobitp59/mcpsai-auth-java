package in.aircwou.mcpsai.auth.spring.health;

import in.aircwou.mcpsai.auth.spring.McpHubAuthProperties;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.HealthIndicator;

import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;

/**
 * Spring Boot Actuator health indicator that checks JWKS endpoint reachability.
 *
 * <p>Reports UP if the JWKS endpoint responds with HTTP 200 within 3 seconds.</p>
 */
public class McpHubJwksHealthIndicator implements HealthIndicator {

    private final McpHubAuthProperties properties;

    public McpHubJwksHealthIndicator(McpHubAuthProperties properties) {
        this.properties = properties;
    }

    @Override
    public Health health() {
        String jwksUrl = properties.getJwksUrl();
        try {
            URL url = URI.create(jwksUrl).toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            int status = conn.getResponseCode();
            conn.disconnect();

            if (status == 200) {
                return Health.up()
                        .withDetail("jwksUrl", jwksUrl)
                        .build();
            } else {
                return Health.down()
                        .withDetail("jwksUrl", jwksUrl)
                        .withDetail("httpStatus", status)
                        .build();
            }
        } catch (Exception e) {
            return Health.down()
                    .withDetail("jwksUrl", jwksUrl)
                    .withException(e)
                    .build();
        }
    }
}
