---
description: "The SPIFFE Spring Boot artifacts, the dependencies they bring, and their Java module names."
---

# Modules

Most applications need exactly one dependency: `spiffe-spring-boot-starter`. It holds all the auto-configuration and brings in the Spring-free core. Add `spiffe-spring-boot-test` at test scope to [test your application](testing-your-app.md) without an agent.

![The modules: starter, core and test support](img/modules.svg){ width="100%" }

<!-- cols: 2,3 -->
| Artifact | Purpose |
|-----------------------------|-------------------------------------------|
| `spiffe-spring-boot-starter` | The dependency an application adds, with all the auto-configuration. Every integration (servlet, WebFlux, Spring Security, HTTP clients, Actuator) is optional and only activates when its classes are on the classpath. |
| `spiffe-spring-boot-test` | Test support, at test scope: `@AutoConfigureSpiffe` gives the application an in-memory identity from a throwaway trust domain, and `spiffePeer(...)` makes MockMvc requests and `WebTestClient` exchanges come from a given SPIFFE ID. |
| `spiffe-spring-boot-core` | Spring-free code: the identity source (on java-spiffe's Workload API client), its `grpc-netty-shaded` transport, java-spiffe's rotating key and trust managers, and the JWT-SVID cache and validator. |

## What each module depends on

The starter depends on the core, so an application gets both through the starter, at one version. The test module depends on the starter.

<!-- cols: 2,3 -->
| Artifact | Dependencies |
|-----------------------------|-------------------------------------------|
| `spiffe-spring-boot-starter` | `spiffe-spring-boot-core` and `spring-boot-starter`. Optional, so they come from your application: `spring-webmvc`, `spring-webflux`, `spring-boot-tomcat`, `spring-boot-jetty`, `spring-boot-reactor-netty`, `spring-boot-restclient`, `spring-boot-webclient`, `spring-boot-http-client`, `httpclient5`, `micrometer-core`, `spring-security-web`, `spring-security-config`, `spring-security-oauth2-jose`, `spring-boot-health` and `spring-boot-actuator-autoconfigure`. |
| `spiffe-spring-boot-test` | `spiffe-spring-boot-starter`, `spring-boot-test`, `spring-test` and `bcpkix-jdk18on` (Bouncy Castle, which issues the test certificates). Optional, so they come from your application: `jakarta.servlet-api` (for MockMvc) and `spring-webflux` (for `WebTestClient`). |
| `spiffe-spring-boot-core` | `java-spiffe-core`, `java-spiffe-provider` (without its `grpc-netty-linux` transport), `grpc-netty-shaded` and `grpc-api`. No Spring. |

## Dependencies worth knowing

- **java-spiffe's Workload API client.** The identity source watches the Workload API through java-spiffe-core's `DefaultWorkloadApiClient`, and builds on its SPIFFE ID, SVID and bundle types and validators. TLS uses java-spiffe-provider's `SpiffeKeyManager` and `SpiffeTrustManager`, fed by the identity source (a java-spiffe `X509Source`), and its `SpiffeSslContextFactory` for the SSL context, which also validates the peer on resumed sessions.
- **gRPC with shaded Netty.** The core plugs a transport built on `grpc-netty-shaded` into java-spiffe (through its `GrpcChannelProvider` service): epoll on Linux, NIO unix sockets elsewhere. You don't need java-spiffe's platform-specific `grpc-netty-*` artifacts, and it never clashes with Reactor Netty.
- **gRPC and protobuf versions come from Spring Boot.** The starter is built and tested against the versions Spring Boot 4.2.1 manages, which are the ones your application resolves.

## Java modules

Every jar declares an `Automatic-Module-Name`, so it can be used from a modular application:

<!-- cols: 2,3 -->
| Artifact                     | Module name                          |
|------------------------------|--------------------------------------|
| `spiffe-spring-boot-core`    | `io.spiffe.springboot.core`          |
| `spiffe-spring-boot-starter` | `io.spiffe.springboot.autoconfigure` |
| `spiffe-spring-boot-test`    | `io.spiffe.springboot.test`          |

## Packages of the starter

The types an application uses are outside the `autoconfigure` packages, which hold only the auto-configurations, their conditions and `SpiffeProperties`:

<!-- cols: 2,3 -->
| Package | Types |
|-----------------------------|-------------------------------------------|
| `io.spiffe.springboot.web` | `@SpiffePeer`, `SpiffePeers`, `SpiffeAuthorizationPolicy`, `SpiffeAuthorizationMode`, `SpiffePeerDenialListener`, `SpiffePeerDenial`, the peer filters and argument resolvers |
| `io.spiffe.springboot.security` | `SpiffeHttpConfigurer`, `SpiffeServerHttpSecurity`, `SpiffeAuthorizationManagers`, `SpiffeAuthorization`, `SpiffeIdX509PrincipalExtractor` |
| `io.spiffe.springboot.jwt` | `SpiffeJwtDecoder`, `SpiffeJwtAudienceResolver`, `SpiffeJwtClientHttpRequestInterceptor`, `SpiffeJwtExchangeFilterFunction` |
| `io.spiffe.springboot.ssl` | `SpiffeSslBundle`, `SpiffeSslBundleRegistrar` |
| `io.spiffe.springboot.actuate` | `SpiffeHealthIndicator`, `SpiffeInfoContributor` |
| `io.spiffe.springboot.observe` | `SpiffeSvidRotatedEvent` |

## Packages of the test module

<!-- cols: 2,3 -->
| Package | Types |
|-----------------------------|-------------------------------------------|
| `io.spiffe.springboot.test.autoconfigure` | `@AutoConfigureSpiffe`, `SpiffeTestAutoConfiguration` |
| `io.spiffe.springboot.test.identity` | `SpiffeTestIdentitySource` |
| `io.spiffe.springboot.test.web` | `SpiffeMockMvcRequestPostProcessors`, `SpiffeWebTestClientConfigurers` |

Packages named `internal` are not API.
