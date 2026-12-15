package io.github.aljath.secureboot.autoconfigure;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

public class SecureBootJwtAuthenticationConverterTest {

	@Test
	void shouldExtractRolesFromJwt() {

	    SecureBootAuthorizationProperties properties =
	            new SecureBootAuthorizationProperties();

	    SecureBootJwtAuthenticationConverter converter =
	            new SecureBootJwtAuthenticationConverter();

	    Jwt jwt = Jwt.withTokenValue("test-token")
	            .header("alg", "none")
	            .claim("roles", List.of("ADMIN", "USER"))
	            .build();

	    JwtAuthenticationConverter authenticationConverter =
	            converter.create(properties);

	    var authentication =
	            authenticationConverter.convert(jwt);

	    List<String> authorities = authentication.getAuthorities()
	            .stream()
	            .map(GrantedAuthority::getAuthority)
	            .toList();

	    assertThat(authorities)
	            .contains("ROLE_ADMIN", "ROLE_USER");
	}
	
	@Test
	void shouldExtractScopesFromJwt() {

	    SecureBootAuthorizationProperties properties =
	            new SecureBootAuthorizationProperties();

	    SecureBootJwtAuthenticationConverter converter =
	            new SecureBootJwtAuthenticationConverter();

	    Jwt jwt = Jwt.withTokenValue("test-token")
	            .header("alg", "none")
	            .claim("scope", "read write")
	            .build();

	    JwtAuthenticationConverter authenticationConverter =
	            converter.create(properties);

	    var authentication =
	            authenticationConverter.convert(jwt);

	    List<String> authorities = authentication.getAuthorities()
	            .stream()
	            .map(GrantedAuthority::getAuthority)
	            .toList();

	    assertThat(authorities)
	            .contains("SCOPE_read", "SCOPE_write");
	}
	
	@Test
	void shouldCombineRolesAndScopesFromJwt() {

	    SecureBootAuthorizationProperties properties =
	            new SecureBootAuthorizationProperties();

	    SecureBootJwtAuthenticationConverter converter =
	            new SecureBootJwtAuthenticationConverter();

	    Jwt jwt = Jwt.withTokenValue("test-token")
	            .header("alg", "none")
	            .claim("roles", List.of("ADMIN", "USER"))
	            .claim("scope", "read write")
	            .build();

	    var authentication = converter.create(properties).convert(jwt);

	    List<String> authorities = authentication.getAuthorities()
	            .stream()
	            .map(GrantedAuthority::getAuthority)
	            .toList();

	    assertThat(authorities).contains(
	            "ROLE_ADMIN",
	            "ROLE_USER",
	            "SCOPE_read",
	            "SCOPE_write"
	    );
	}
	
	@Test
	void shouldSupportCustomRoleClaimName() {

	    SecureBootAuthorizationProperties properties =
	            new SecureBootAuthorizationProperties();

	    properties.setRoleClaim("authorities");

	    SecureBootJwtAuthenticationConverter converter =
	            new SecureBootJwtAuthenticationConverter();

	    Jwt jwt = Jwt.withTokenValue("test-token")
	            .header("alg", "none")
	            .claim("authorities", List.of("ADMIN", "USER"))
	            .build();

	    var authentication = converter.create(properties).convert(jwt);

	    List<String> authorities = authentication.getAuthorities()
	            .stream()
	            .map(GrantedAuthority::getAuthority)
	            .toList();

	    assertThat(authorities)
	            .contains("ROLE_ADMIN", "ROLE_USER");
	}
	
}
