
package io.github.aljath.secureboot.autoconfigure;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

/**
 * Main auto-configuration entry point for SecureBoot.
 *
 * <p>Registers SecureBoot configuration properties and imports
 * the JWT and security configurations when SecureBoot is enabled.</p>
 *
 * <p>Auto-configuration is enabled by default and can be disabled
 * using {@code secureboot.enabled=false}.</p>
 */
@AutoConfiguration
@ConditionalOnProperty(
        prefix = "secureboot",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = true
)
@EnableConfigurationProperties({
        SecureBootProperties.class,
        SecureBootAuthorizationProperties.class
})
@Import({
        SecureBootSecurityConfiguration.class,
        SecureBootJwtConfiguration.class
})
public class SecureBootAutoConfiguration {

    /**
     * Creates the auto-configuration entry point.
     */
    public SecureBootAutoConfiguration() {
    }

    /**
     * Creates the validator for SecureBoot authorization properties.
     *
     * @param properties authorization configuration properties
     * @return initialized authorization validator
     */
    @Bean
    public SecureBootAuthorizationValidator secureBootAuthorizationValidator(
            SecureBootAuthorizationProperties properties) {
        return new SecureBootAuthorizationValidator(properties);
    }
}
