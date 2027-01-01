# Changelog

## [Unreleased]

First version, under the SPIFFE organization (groupId `io.spiffe`): SPIFFE workload identity for Spring Boot
4.0.9 or later, 4.1.2 or later and 4.2, and Java 17 or later, built on java-spiffe 0.10.1.

- **Identity** from any SPIFFE Workload API: the socket comes from `spiffe.workload-api.socket`,
  `SPIFFE_ENDPOINT_SOCKET` (a `unix:` or `tcp:` URI) or a well-known SPIRE path; SVIDs and bundles rotate with no
  restart, and the watches reconnect with backoff. Bundle updates apply even when they carry no SVID matching
  `spiffe.workload-api.svid-hint`.
- **mTLS** through a `spiffe` SSL bundle for Tomcat, Jetty and Reactor Netty servers and for `RestClient`,
  `RestTemplate` and `WebClient`; peers are verified by SPIFFE ID, also on resumed TLS sessions
  (except by the Reactor Netty client; see the README's known limitations). With a SPIFFE bundle, the main server's
  `server.ssl.client-auth` defaults to `need`.
- **Client certificate chains verified per trust domain**: the peer filters take a caller's SPIFFE ID only from a
  chain that the bundle of its own trust domain verifies, whatever CAs the server trusts; their constructors take the
  bundles. A server that mixes SPIFFE and other bundles cannot ask for client certificates. Spring Security's SPIFFE
  X.509 authentication trusts only callers the peer filter recorded, and `SpiffeIdX509PrincipalExtractor` is no longer
  public (it reads the ID without verifying the chain). `spiffePeer(...)` in tests also works for callers of other test
  trust domains, as if federated. An X.509-SVID must carry exactly one URI SAN, and the `spiffe` bundle's trust store
  holds the workload's own trust domain only (SPIFFE Federation).
- **Authorization by SPIFFE ID**: allow-lists, rules per path that deny unmatched requests unless you allow them, an audit
  mode, `@SpiffePeer`, and Spring Security integration for servlet and WebFlux applications.
- **JWT-SVIDs**: a Spring Security `JwtDecoder` that validates them against the live JWT bundles, and a `RestClient`
  interceptor and a `WebClient` filter that attach cached ones to outgoing calls. A refused token gets the fixed
  message `invalid JWT-SVID` (the reason is logged at DEBUG); tokens are sent over HTTPS only, unless
  `spiffe.jwt.client.allow-plain-http=true`.
- **Operations**: a `spiffe` health indicator and info contributor, Micrometer meters, and Spring AOT support.
- **A Spring-free core module** usable from any Java application.
- **Test support for applications** (`spiffe-spring-boot-test`): `@AutoConfigureSpiffe` gives a test application an
  in-memory identity, so the `spiffe` SSL bundle and the peer filter work without an agent, and `spiffePeer(...)`
  makes MockMvc requests and `WebTestClient` exchanges come from a given SPIFFE ID.
- **Changed since the snapshots:** `SpiffeAuthorizationPolicy.Request.path()` no longer includes Spring MVC's
  servlet path, so a policy of your own that matches `/api/...` under `spring.mvc.servlet.path=/api` must drop the
  prefix; `spiffe.mtls.server.exclude-paths` keeps it. A `spiffe.mtls.server.rules` path that starts with the
  servlet path, or does not start with `/`, stops startup.
- **Tests** that need no infrastructure, and integration tests against a real SPIRE server and agent.
