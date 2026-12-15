package io.github.aljath.secureboot.autoconfigure;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.authentication.DelegatingJwtGrantedAuthoritiesConverter;

public class SecureBootJwtAuthenticationConverter {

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
