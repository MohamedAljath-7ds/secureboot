
package io.github.aljath.secureboot.autoconfigure;

import org.springframework.security.oauth2.server.resource.authentication.DelegatingJwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

/**
 * Creates a JWT authentication converter for SecureBoot.
 *
 * <p>Combines authorities extracted from standard JWT scope claims
 * with roles extracted from the configured role claim.</p>
 *
 * <p>Scope authorities use Spring Security's default {@code SCOPE_}
 * prefix, while role authorities use the {@code ROLE_} prefix.</p>
 */
public class SecureBootJwtAuthenticationConverter {

    /**
     * Creates a SecureBoot JWT authentication converter factory.
     */
    public SecureBootJwtAuthenticationConverter() {
    }

    /**
     * Creates a JWT authentication converter using SecureBoot authorization
     * properties.
     *
     * @param properties authorization properties containing the role claim name
     * @return configured JWT authentication converter
     */
    public JwtAuthenticationConverter create(
            SecureBootAuthorizationProperties properties) {

        JwtGrantedAuthoritiesConverter scopeConverter =
                new JwtGrantedAuthoritiesConverter();

        JwtGrantedAuthoritiesConverter roleConverter =
                new JwtGrantedAuthoritiesConverter();

        roleConverter.setAuthoritiesClaimName(
                properties.getRoleClaim()
        );

        roleConverter.setAuthorityPrefix("ROLE_");

        DelegatingJwtGrantedAuthoritiesConverter authoritiesConverter =
                new DelegatingJwtGrantedAuthoritiesConverter(
                        scopeConverter,
                        roleConverter
                );

        JwtAuthenticationConverter authenticationConverter =
                new JwtAuthenticationConverter();

        authenticationConverter.setJwtGrantedAuthoritiesConverter(
                authoritiesConverter
        );

        return authenticationConverter;
    }
}
