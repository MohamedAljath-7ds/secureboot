package io.github.aljath.secureboot.autoconfigure;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import java.security.interfaces.RSAPublicKey;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.springframework.security.oauth2.jwt.Jwt;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.sun.net.httpserver.HttpServer;
import com.nimbusds.jose.JOSEException;

public class JwtTestKeys {

	static final KeyPair KEY_PAIR = generateRsaKeyPair();
	
	public static KeyPair generateRsaKeyPair() {

	    try {
	        KeyPairGenerator generator =
	                KeyPairGenerator.getInstance("RSA");

	        generator.initialize(2048);

	        return generator.generateKeyPair();

	    } catch (NoSuchAlgorithmException exception) {
	        throw new IllegalStateException(
	                "Unable to generate RSA key pair", exception
	        );
	    }
	}
	
	public static JwtEncoder jwtEncoder() {

	    RSAKey rsaKey = new RSAKey.Builder(
	            (java.security.interfaces.RSAPublicKey) KEY_PAIR.getPublic()
	    )
	    .privateKey(KEY_PAIR.getPrivate())
	    .keyID("secureboot-test-key")
	    .build();

	    return new NimbusJwtEncoder(
	            (selector, context) -> selector.select(new JWKSet(rsaKey))
	    );
	}
	
	public static String createToken() {

	    Instant now = Instant.now();

	    JwtClaimsSet claims = JwtClaimsSet.builder()
	            .issuer("https://issuer.example.com")
	            .subject("secureboot-user")
	            .audience(List.of("orders-api"))
	            .issuedAt(now)
	            .expiresAt(now.plusSeconds(600))
	            .build();

	    return jwtEncoder()
	            .encode(JwtEncoderParameters.from(claims))
	            .getTokenValue();
	}

	public static JwtDecoder jwtDecoder() {

	    NimbusJwtDecoder decoder = NimbusJwtDecoder
	            .withPublicKey((RSAPublicKey) KEY_PAIR.getPublic())
	            .build();

	    decoder.setJwtValidator(
	            JwtValidators.createDefaultWithIssuer(
	                    "https://issuer.example.com"
	            )
	    );

	    return decoder;
	}
	
	public static String createExpiredToken() {

	    Instant now = Instant.now();

	    JwtClaimsSet claims = JwtClaimsSet.builder()
	            .issuer("https://issuer.example.com")
	            .subject("secureboot-user")
	            .issuedAt(now.minusSeconds(1200))
	            .expiresAt(now.minusSeconds(600))
	            .build();

	    return jwtEncoder()
	            .encode(JwtEncoderParameters.from(claims))
	            .getTokenValue();
	}
	

	
	public static String createTokenWithDifferentKey() {

	    KeyPair differentKeyPair = generateRsaKeyPair();

	    RSAKey rsaKey = new RSAKey.Builder(
	            (java.security.interfaces.RSAPublicKey)
	                    differentKeyPair.getPublic()
	    )
	    .privateKey(differentKeyPair.getPrivate())
	    .keyID("different-test-key")
	    .build();

	    JwtEncoder encoder = new NimbusJwtEncoder(
	            (selector, context) ->
	                    selector.select(new JWKSet(rsaKey))
	    );

	    Instant now = Instant.now();

	    JwtClaimsSet claims = JwtClaimsSet.builder()
	            .issuer("https://issuer.example.com")
	            .subject("secureboot-user")
	            .issuedAt(now)
	            .expiresAt(now.plusSeconds(600))
	            .build();

	    return encoder.encode(
	            JwtEncoderParameters.from(claims)
	    ).getTokenValue();
	}
	
	public static String createTokenWithWrongIssuer() {

	    Instant now = Instant.now();

	    JwtClaimsSet claims = JwtClaimsSet.builder()
	            .issuer("https://untrusted.example.com")
	            .subject("secureboot-user")
	            .issuedAt(now)
	            .expiresAt(now.plusSeconds(600))
	            .build();

	    return jwtEncoder()
	            .encode(JwtEncoderParameters.from(claims))
	            .getTokenValue();
	}
	
	public static String jwkSetJson() {

	    RSAKey rsaKey = new RSAKey.Builder(
	            (RSAPublicKey) KEY_PAIR.getPublic()
	    )
	    .keyID("secureboot-test-key")
	    .keyUse(com.nimbusds.jose.jwk.KeyUse.SIGNATURE)
	    .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
	    .build();

	    return new JWKSet(rsaKey).toString();
	}
	
    public static HttpServer startJwkServer() throws IOException {

        HttpServer server = HttpServer.create(
                new InetSocketAddress("localhost", 0), 0
        );

        server.createContext("/jwks", exchange -> {

            byte[] response = JwtTestKeys.jwkSetJson()
                    .getBytes(StandardCharsets.UTF_8);

            exchange.getResponseHeaders()
                    .set("Content-Type", "application/json");

            exchange.sendResponseHeaders(200, response.length);

            try (var output = exchange.getResponseBody()) {
                output.write(response);
            }
        });

        server.start();

        return server;
    }
    
    public static String jwkSetUri(HttpServer server) {

        return "http://localhost:"
                + server.getAddress().getPort()
                + "/jwks";
    }
    
    public static String createTokenWithWrongAudience() {

        Instant now = Instant.now();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("https://issuer.example.com")
                .subject("secureboot-user")
                .audience(List.of("payments-api"))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(600))
                .build();

        return jwtEncoder()
                .encode(JwtEncoderParameters.from(claims))
                .getTokenValue();
    }
    
    public static String createTokenWithoutAudience() {

        Instant now = Instant.now();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("https://issuer.example.com")
                .subject("secureboot-user")
                .issuedAt(now)
                .expiresAt(now.plusSeconds(600))
                .build();

        return jwtEncoder()
                .encode(JwtEncoderParameters.from(claims))
                .getTokenValue();
    }
    

public static String createTokenWithRole(String username, String role) {

    Instant now = Instant.now();

    JwtClaimsSet claims = JwtClaimsSet.builder()
            .issuer("https://issuer.example.com")
            .subject(username)
            .audience(List.of("orders-api"))
            .issuedAt(now)
            .expiresAt(now.plusSeconds(600))
            .claim("roles", List.of(role))
            .build();

    return jwtEncoder()
            .encode(JwtEncoderParameters.from(claims))
            .getTokenValue();
}

public static String createTokenWithCustomRoleClaim(
        String username, String role) {

    Instant now = Instant.now();

    JwtClaimsSet claims = JwtClaimsSet.builder()
            .issuer("https://issuer.example.com")
            .subject(username)
            .audience(List.of("orders-api"))
            .issuedAt(now)
            .expiresAt(now.plusSeconds(600))
            .claim("permissions", List.of(role))
            .build();

    return jwtEncoder().encode(
            JwtEncoderParameters.from(claims)
    ).getTokenValue();
}


public static String createTokenWithStringAudience() {

    Instant now = Instant.now();

    JwtClaimsSet claims = JwtClaimsSet.builder()
            .issuer("https://issuer.example.com")
            .subject("secureboot-user")
            .issuedAt(now)
            .expiresAt(now.plusSeconds(600))
            .claim("aud", "orders-api")
            .build();

    return jwtEncoder().encode(
            JwtEncoderParameters.from(claims)
    ).getTokenValue();
}


}
