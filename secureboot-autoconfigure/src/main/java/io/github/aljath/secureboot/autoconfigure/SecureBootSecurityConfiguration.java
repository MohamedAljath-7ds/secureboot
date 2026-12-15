package io.github.aljath.secureboot.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
public class SecureBootSecurityConfiguration {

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