
package io.github.aljath.secureboot.autoconfigure;

import java.util.HashSet;
import java.util.Set;

/**
 * Validates SecureBoot authorization configuration during initialization.
 *
 * <p>Checks that role claims, endpoint paths, and required roles
 * are configured correctly before authorization rules are applied.</p>
 */
public class SecureBootAuthorizationValidator {

    private final SecureBootAuthorizationProperties properties;

    /**
     * Creates a validator and immediately validates the supplied properties.
     *
     * @param properties SecureBoot authorization configuration
     * @throws IllegalStateException if the configuration is invalid
     * @throws IllegalArgumentException if properties is null
     */
    public SecureBootAuthorizationValidator(
            SecureBootAuthorizationProperties properties) {

        if (properties == null) {
            throw new IllegalArgumentException(
                    "SecureBoot authorization properties must not be null."
            );
        }

        this.properties = properties;
        validate();
    }

    /**
     * Validates the authorization configuration.
     *
     * <p>Validation is skipped when role-based authorization is disabled.
     * Otherwise, it checks the role claim, rules, endpoint paths,
     * duplicate paths, and required roles.</p>
     *
     * @throws IllegalStateException if any authorization setting is invalid
     */
    private void validate() {

        if (!properties.isEnabled()) {
            return;
        }

        if (properties.getRoleClaim() == null
                || properties.getRoleClaim().isBlank()) {

            throw new IllegalStateException(
                    "SecureBoot authorization role-claim must not be blank."
            );
        }

        if (properties.getRules() == null) {

            throw new IllegalStateException(
                    "SecureBoot authorization rules must not be null."
            );
        }

        Set<String> registeredPaths = new HashSet<>();

        for (SecureBootAuthorizationProperties.Rule rule :
                properties.getRules()) {

            if (rule == null) {

                throw new IllegalStateException(
                        "SecureBoot authorization rule must not be null."
                );
            }

            if (rule.getPath() == null || rule.getPath().isBlank()) {

                throw new IllegalStateException(
                        "SecureBoot authorization rule path must not be blank."
                );
            }

            if (!registeredPaths.add(rule.getPath())) {

                throw new IllegalStateException(
                        "Duplicate SecureBoot authorization rule path: "
                                + rule.getPath()
                );
            }

            if (rule.getRoles() == null || rule.getRoles().isEmpty()) {

                throw new IllegalStateException(
                        "SecureBoot authorization rule must have at least one role."
                );
            }

            for (String role : rule.getRoles()) {

                if (role == null || role.isBlank()) {

                    throw new IllegalStateException(
                            "SecureBoot authorization roles must not be blank."
                    );
                }
            }
        }
    }
}
