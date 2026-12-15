
package io.github.aljath.secureboot.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Configures the default Spring Security filter chain for SecureBoot.
 *
 * <p>Applies JWT authentication and configured role-based authorization
 * rules to incoming HTTP requests.</p>
 *
 * <p>This configuration backs off when the application provides
 * its own {@link SecurityFilterChain}.</p>
 */
@Configuration(proxyBeanMethods = false)
public class SecureBootSecurityConfiguration {

    /**
     * Creates the SecureBoot security configuration.
     */
    public SecureBootSecurityConfiguration() {
    }

    /**
     * Creates the default security filter chain when no custom filter chain
     * is registered.
     *
     * <p>Configured endpoint rules require the specified roles.
     * All other requests require authentication.</p>
     *
     * @param http Spring Security HTTP security builder
     * @param authorizationProperties SecureBoot authorization properties
     * @param authorizationValidator validator ensuring authorization
     *                                properties are valid
     * @return configured security filter chain
     * @throws Exception if the security filter chain cannot be built
     */
    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain secureBootFilterChain(
            HttpSecurity http,
            SecureBootAuthorizationProperties authorizationProperties,
            SecureBootAuthorizationValidator authorizationValidator)
            throws Exception {

        JwtAuthenticationConverter authenticationConverter =
                new SecureBootJwtAuthenticationConverter()
                        .create(authorizationProperties);

        http.authorizeHttpRequests(auth -> {
            if (authorizationProperties.isEnabled()) {
                for (SecureBootAuthorizationProperties.Rule rule :
                        authorizationProperties.getRules()) {
                    auth.requestMatchers(rule.getPath())
                            .hasAnyRole(rule.getRoles().toArray(new String[0]));
                }
            }
            auth.anyRequest().authenticated();
        });

        http.oauth2ResourceServer(oauth2 ->
                oauth2.jwt(jwt ->
                        jwt.jwtAuthenticationConverter(authenticationConverter)
                )
        );

        return http.build();
    }
}
