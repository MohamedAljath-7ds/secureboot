
package io.github.aljath.secureboot.autoconfigure;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "secureboot.jwt.issuer-uri=https://issuer.example.com",
        "secureboot.jwt.audience=orders-api",
        "secureboot.authorization.enabled=true",
        "secureboot.authorization.role-claim=permissions",
        "secureboot.authorization.rules[0].path=/api/admin/**",
        "secureboot.authorization.rules[0].roles[0]=ADMIN"
})
@AutoConfigureMockMvc
class SecureBootCustomRoleClaimIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private static HttpServer jwkServer;

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {

        try {
            jwkServer = JwtTestKeys.startJwkServer();
        } catch (IOException exception) {
            throw new IllegalStateException(
                    "Unable to start test JWKS server", exception
            );
        }

        registry.add(
                "secureboot.jwt.jwk-set-uri",
                () -> JwtTestKeys.jwkSetUri(jwkServer)
        );
    }

    @AfterAll
    static void stopJwkServer() {
        if (jwkServer != null) {
            jwkServer.stop(0);
        }
    }

    @Test
    void shouldAllowAdminWithCustomRoleClaim() throws Exception {

        String token = JwtTestKeys.createTokenWithCustomRoleClaim(
                "admin",
                "ADMIN"
        );

        mockMvc.perform(
                get("/api/admin/dashboard")
                        .header("Authorization", "Bearer " + token)
        )
        .andExpect(status().isOk())
        .andExpect(content().string("Admin access granted"));
    }
    
    @Test
    void shouldForbidUserWithCustomRoleClaim() throws Exception {

        String token = JwtTestKeys.createTokenWithCustomRoleClaim(
                "user",
                "USER"
        );

        mockMvc.perform(
                get("/api/admin/dashboard")
                        .header("Authorization", "Bearer " + token)
        )
        .andExpect(status().isForbidden());
    }
}
