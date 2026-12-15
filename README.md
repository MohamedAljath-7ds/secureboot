

\# SecureBoot



\*\*A reusable Spring Boot security starter for JWT authentication and role-based authorization.\*\*



SecureBoot simplifies JWT-based security configuration in Spring Boot applications using Spring Security OAuth2 Resource Server.



It provides:



\- JWT signature and expiration validation.

\- Issuer and audience validation.

\- Configurable role-based access control (RBAC).

\- Custom JWT role claim mapping.

\- Automatic Spring Boot configuration.

\- Support for custom security configurations.



\## Requirements



\- Java 17 or later

\- Spring Boot 3.5.x

\- Maven 3.8+



\## Installation



Add the SecureBoot starter dependency to your Spring Boot application's `pom.xml`:



```xml

<dependency>

&#x20;   <groupId>io.github.aljath</groupId>

&#x20;   <artifactId>secureboot-starter</artifactId>

&#x20;   <version>1.0.0</version>

</dependency>

```



> \*\*Note:\*\* SecureBoot is currently under development. The published Maven Central release will be available in a future version.



\## JWT Configuration



### Configure SecureBoot

Configure your identity provider and authorization rules in `application.yml`:

```yaml
server:
  port: 8080

secureboot:
  enabled: true
  jwt:
    issuer-uri: https://identity.example.com
    jwk-set-uri: https://identity.example.com/.well-known/jwks.json
    audience: orders-api

  authorization:
    enabled: true
    role-claim: roles
    rules:
      - path: /api/admin/**
        roles:
          - ADMIN

      - path: /api/user/**
        roles:
          - USER
```


\### Configuration Properties



| Property | Description |

|---|---|

| `secureboot.enabled` | Enables or disables SecureBoot. Defaults to `true`. |

| `secureboot.jwt.issuer-uri` | Expected JWT issuer. Required. |

| `secureboot.jwt.jwk-set-uri` | Optional JWKS endpoint for retrieving public signing keys. |

| `secureboot.jwt.audience` | Optional expected JWT audience. |



SecureBoot validates JWT signatures, expiration timestamps and issuer claims. When an audience is configured, the JWT must also contain that audience.



When `jwk-set-uri` is provided, SecureBoot uses that endpoint to retrieve public signing keys. Otherwise, it uses issuer-based metadata discovery. The issuer URI remains required in both cases.



\## Role-Based Authorization (RBAC)



Define endpoint access rules in `application.yml`:



```yaml

secureboot:

&#x20; authorization:

&#x20;   enabled: true

&#x20;   role-claim: roles

&#x20;   rules:

&#x20;     - path: /api/admin/\*\*

&#x20;       roles:

&#x20;         - ADMIN



&#x20;     - path: /api/user/\*\*

&#x20;       roles:

&#x20;         - USER

```



\### How It Works



\- Requests must contain a valid JWT.

\- Users with the required roles can access matching endpoints.

\- Authenticated users without the required roles receive `403 Forbidden`.

\- Requests without a valid JWT receive `401 Unauthorized`.

\- Unspecified endpoints require authentication by default.



Setting `secureboot.authorization.enabled` to `false` disables configured role-based authorization rules. JWT authentication remains enabled, and all requests still require authentication.



\### Custom JWT Role Claims



If your identity provider uses a different claim name, configure it:



```yaml

secureboot:

&#x20; authorization:

&#x20;   role-claim: permissions

```



Example JWT claim:



```json

{

&#x20; "sub": "admin",

&#x20; "permissions": \["ADMIN"]

}

```



SecureBoot converts the configured role claim into Spring Security authorities using the `ROLE\_` prefix.



\*\*Important:\*\* Provide unprefixed role names in your JWT, such as `ADMIN` instead of `ROLE\_ADMIN`.



\## Security Behavior



| HTTP Status | Meaning |

|---|---|

| `200 OK` | Request is authorized. |

| `401 Unauthorized` | JWT is missing, expired or invalid. |

| `403 Forbidden` | JWT is valid, but the user lacks the required role. |



\## Custom Security Configuration



SecureBoot provides a default `SecurityFilterChain` when the application does not define one.



If your application already provides its own `SecurityFilterChain`, SecureBoot backs off and does not register its default filter chain.



Similarly, an application-provided `JwtDecoder` takes precedence over SecureBoot's default decoder.



This allows developers to customize their security configuration without being forced to use SecureBoot defaults.



\## Complete Configuration Example



```yaml

server:

&#x20; port: 8080



secureboot:

&#x20; enabled: true



&#x20; jwt:

&#x20;   issuer-uri: https://identity.example.com

&#x20;   jwk-set-uri: https://identity.example.com/.well-known/jwks.json

&#x20;   audience: orders-api



&#x20; authorization:

&#x20;   enabled: true

&#x20;   role-claim: roles

&#x20;   rules:

&#x20;     - path: /api/admin/\*\*

&#x20;       roles:

&#x20;         - ADMIN



&#x20;     - path: /api/user/\*\*

&#x20;       roles:

&#x20;         - USER

```



\## Project Architecture



SecureBoot uses a multi-module Maven structure:



\- `secureboot-parent` – Parent Maven project.

\- `secureboot-autoconfigure` – Security implementation and Spring Boot auto-configuration.

\- `secureboot-starter` – Starter dependency that brings in the auto-configuration module.



The consumer application only needs to declare the `secureboot-starter` dependency.



\## Project Status



SecureBoot is currently under active development.



\### Implemented Features



\- \[x] JWT signature validation

\- \[x] JWT expiration validation

\- \[x] JWT issuer validation

\- \[x] JWT audience validation

\- \[x] Role-based authorization

\- \[x] Custom JWT role claim mapping

\- \[x] Spring Boot auto-configuration

\- \[x] Custom `SecurityFilterChain` support

\- \[x] Custom `JwtDecoder` support

\- \[x] Unit and integration tests



\### Planned Improvements



\- \[ ] Public Maven Central release

\- \[ ] Comprehensive usage examples

\- \[ ] Additional authorization features



\## License



This project is intended to be released under the Apache License 2.0.



The license will be finalized with the addition of the `LICENSE` file.



