
package io.github.aljath.secureboot.autoconfigure;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

public class SecureBootAuthorizationValidatorTest {

    @Test
    void shouldAcceptValidAuthorizationConfiguration() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        SecureBootAuthorizationProperties.Rule rule =
                new SecureBootAuthorizationProperties.Rule();

        rule.setPath("/api/admin/**");
        rule.setRoles(List.of("ADMIN"));

        properties.setRules(List.of(rule));

        assertThatCode(() ->
                new SecureBootAuthorizationValidator(properties)
        ).doesNotThrowAnyException();
    }

    @Test
    void shouldRejectBlankPath() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        SecureBootAuthorizationProperties.Rule rule =
                new SecureBootAuthorizationProperties.Rule();

        rule.setPath(" ");
        rule.setRoles(List.of("ADMIN"));

        properties.setRules(List.of(rule));

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("path must not be blank");
    }

    @Test
    void shouldRejectMissingRoles() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        SecureBootAuthorizationProperties.Rule rule =
                new SecureBootAuthorizationProperties.Rule();

        rule.setPath("/api/admin/**");
        rule.setRoles(null);

        properties.setRules(List.of(rule));

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("at least one role");
    }

    @Test
    void shouldRejectBlankRole() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        SecureBootAuthorizationProperties.Rule rule =
                new SecureBootAuthorizationProperties.Rule();

        rule.setPath("/api/admin/**");
        rule.setRoles(List.of(" "));

        properties.setRules(List.of(rule));

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("roles must not be blank");
    }

    @Test
    void shouldRejectDuplicatePaths() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        SecureBootAuthorizationProperties.Rule first =
                new SecureBootAuthorizationProperties.Rule();

        first.setPath("/api/admin/**");
        first.setRoles(List.of("ADMIN"));

        SecureBootAuthorizationProperties.Rule second =
                new SecureBootAuthorizationProperties.Rule();

        second.setPath("/api/admin/**");
        second.setRoles(List.of("USER"));

        properties.setRules(List.of(first, second));

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("Duplicate");
    }

    @Test
    void shouldSkipValidationWhenAuthorizationIsDisabled() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        properties.setEnabled(false);

        SecureBootAuthorizationProperties.Rule rule =
                new SecureBootAuthorizationProperties.Rule();

        rule.setPath("");
        rule.setRoles(null);

        properties.setRules(List.of(rule));

        assertThatCode(() ->
                new SecureBootAuthorizationValidator(properties)
        ).doesNotThrowAnyException();
    }
    
    @Test
    void shouldRejectNullRulesList() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        properties.setRules(null);

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rules must not be null");
    }
    
    @Test
    void shouldRejectNullRuleEntry() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        properties.setRules(java.util.Arrays.asList((SecureBootAuthorizationProperties.Rule) null));

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rule must not be null");
    }
    
    @Test
    void shouldRejectNullRoleClaim() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        properties.setRoleClaim(null);

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("role-claim must not be blank");
    }
    
    @Test
    void shouldRejectBlankRoleClaim() {

        SecureBootAuthorizationProperties properties =
                new SecureBootAuthorizationProperties();

        properties.setRoleClaim(" ");

        assertThatThrownBy(() ->
                new SecureBootAuthorizationValidator(properties)
        )
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("role-claim must not be blank");
    }
    
}
