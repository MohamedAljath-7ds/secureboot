
package io.github.aljath.secureboot.autoconfigure;

import java.util.HashSet;
import java.util.Set;

public class SecureBootAuthorizationValidator {

    private final SecureBootAuthorizationProperties properties;

    public SecureBootAuthorizationValidator(
            SecureBootAuthorizationProperties properties) {

        this.properties = properties;
        validate();
    }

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
