---
description: "Who SPIFFE Spring Boot defends against, what it guarantees about TLS, authorization and JWT-SVIDs, what it does not cover, and the attacks its tests must stop."
---

# Security model

This page states who the starter defends against, what it guarantees, what it does not cover, and which attacks its tests must stop. Changes to TLS, authorization, JWT-SVIDs or the Workload API connection are reviewed against it.

> [!IMPORTANT]
> These are the guarantees for release 0.1.0. The snapshots published before it do not meet all of them yet.

## Attackers

<!-- cols: 1,2,2 -->
| Attacker | Can | Cannot |
|-------------------|---------------------------|---------------------------|
| Caller without an SVID | reach the port, and complete the TLS handshake when client certificates are optional (`server.ssl.client-auth=want`) | present a certificate issued by a trusted SPIFFE authority |
| Workload outside the allow-list | present a valid SVID of a trusted trust domain | change its SPIFFE ID |
| Federated partner | issue X.509-SVIDs and JWT-SVIDs with its own trust domain's authorities | sign with another trust domain's authorities |
| Holder of another CA the application trusts | issue a certificate with any `spiffe://` ID in it | sign with a SPIFFE authority |
| Client crafting a request | choose the path and its encoding, the method, form fields such as `_method`, and the headers | change what the application has already parsed |
| Fake or curious server | answer in place of a service the application calls, and keep the JWT-SVIDs it receives | present an SVID it was not issued |
| Someone with a copied JWT-SVID | send it until it expires | change its audience, its subject or its expiry |
| Local user on the same host | create files and sockets in shared directories such as `/tmp` | write to directories owned by the agent or by root |

## Guarantees

### 1. Trust comes from SPIFFE bundles only { #spiffe-trust }

- On the `spiffe` SSL bundle, a peer's certificate is validated against the bundle of its own trust domain, so a federated partner cannot vouch for an ID in yours.
- A JWT-SVID must be signed by an authority in the JWT bundle of its subject's trust domain.
- The `spiffe` bundle's trust store (`getStores()`) holds the workload's own trust domain only; federated trust domains are never merged into it.
- An X.509-SVID must carry exactly one URI SAN.
- While the starter is enabled, a server that asks for client certificates (`client-auth` set to `want` or `need`) and verifies them with anything other than SPIFFE bundles (`spiffe` or one of `spiffe.ssl.bundles.<name>`), including key material set directly in `server.ssl`, turns off caller identification for the whole application: the HTTP peer filter records no caller, so `@SpiffePeer` answers `401` and the starter's Spring Security integration authenticates nobody. Such an application does not start if it authorizes callers by SPIFFE ID (`allowed-ids`, rules or its own `SpiffeAuthorizationPolicy`) or if the server mixes SPIFFE and other bundles. This covers `server.ssl.bundle`, each `server.ssl.server-name-bundles` entry and `management.server.ssl` on a separate management port. So the HTTP peer filter, `@SpiffePeer` and the starter's Spring Security integration see a SPIFFE ID only from a certificate that an authority of the trust domain it names issued.
- The starter's Spring Security X.509 authentication accepts only a caller that the peer filter recorded; when the filter does not run, as with `spiffe.enabled=false`, it authenticates no workload.

The TLS handshake checks that the certificate has not expired. The startup check cannot see TLS configured outside Spring Boot's server properties, such as a connector added by hand: if you set up TLS yourself, verify client certificates with the `spiffe` bundle's SSL context. If you disable or replace the peer filter and use `SpiffeIdX509PrincipalExtractor` in your own Spring Security configuration, verifying the certificates is up to you; a peer filter you create yourself needs the `SpiffeClientCertificateTrust` bean (`setClientCertificatesTrusted`) to follow this rule.

### 2. Rotation never weakens a check { #rotation }

- A server keeps its SPIFFE SSL context while SVIDs and bundles rotate. With Tomcat this needs Spring Boot 4.0.9 or later on the 4.0 line, or 4.1.2 or later on the 4.1 line; the application does not start on an older version.
- Bundle updates apply even when no SVID in the update matches `spiffe.workload-api.svid-hint`, so a removed authority stops being trusted.
- A peer is validated again when it resumes a TLS session, with the [exceptions listed in the FAQ](faq.md#resumed-sessions).

### 3. Access is closed unless you open it { #fail-closed }

- With a SPIFFE bundle on the main server, a caller without a client certificate cannot complete the TLS handshake unless `server.ssl.client-auth` is set to `want` or `none`.
- `*` means any authenticated SPIFFE ID. A caller without an SVID gets a `401`.
- With `spiffe.mtls.server.rules` but no `allowed-ids`, a request that no rule matches is refused unless `spiffe.mtls.server.unmatched-requests=allow`.
- An invalid pattern stops startup.
- By default, only the health endpoints are exempt from peer authorization.

Three settings leave requests unchecked, and all are your choice:

- With neither `spiffe.mtls.server.allowed-ids` nor `rules`, there is no HTTP check. The `spiffe` SSL bundle still applies `spiffe.ssl.allowed-ids` to every client certificate, but a caller without one gets in when `server.ssl.client-auth` is set to `want` or `none`.
- With `rules` and `spiffe.mtls.server.unmatched-requests=allow`, a request that no rule matches gets in unchecked.
- [Audit mode](features.md#audit-mode) logs the requests it would refuse, and lets them through.

### 4. Authorization sees the request the handler sees { #same-request }

- A rule matches the path as Spring MVC and WebFlux do: without the context path and the servlet path, with each segment decoded and its `;parameters` dropped.
- While rules are set, a path that could be read in two ways is refused, for example one with an encoded slash or a `..` segment.
- A rule matches the method after Spring has applied `_method`, and a rule for `GET` covers `HEAD`.
- Peer authorization runs before Spring Security.

### 5. Responses and logs do not give secrets away { #no-leaks }

- A refused caller gets a status code and a fixed message. Allow-lists, patterns, accepted audiences and validation errors go to the application's logs only.
- Private keys and tokens never appear in logs, error messages or Actuator endpoints.

A `SpiffeAuthorizationPolicy` or a `SpiffePeerDenialListener` of your own has to follow the same rules.

### 6. Outgoing calls prove both sides { #outgoing }

- A client on the `spiffe` SSL bundle checks the server's SPIFFE ID, and accepts only its own trust domain unless you configure other IDs.
- A JWT-SVID is attached only to calls you gave an audience to, and never over plain HTTP unless you opt in.

### 7. Defaults are safe on a shared host { #shared-host }

The starter looks for the agent's socket only in directories that ordinary users cannot write to. To use a socket elsewhere, such as under `/tmp`, configure its address.

## Not covered

- **What the starter relies on:** the Workload API and the SPIFFE authorities behind it, the host's root user, the JVM, and the application's own code and configuration. If one of them is compromised, these guarantees no longer hold.
- **Copied JWT-SVIDs:** a JWT-SVID works for whoever holds it, until it expires. Its audience limits where it is accepted. Prefer mTLS when the TLS connection reaches your service directly.
- **TLS that ends before the application:** behind an ingress or a proxy that terminates TLS, the starter does not see the caller's certificate. Use JWT-SVIDs there.
- **Denial of service:** rate limits and request size limits are up to the application and its infrastructure.

## Differences from the SPIFFE specifications

The starter follows the SPIFFE specifications' MUST requirements. It departs from three SHOULD recommendations:

- **An SVID is kept while the Workload API refuses updates:** when the agent answers `PermissionDenied`, for example after the workload's registration entry was removed, the starter logs it and keeps serving with its current SVID until that SVID expires, instead of dropping it at once.
- **An SVID hint that stops matching keeps the current SVID:** when an update has no SVID matching `spiffe.workload-api.svid-hint`, the starter keeps the current SVID, applies the update's bundles and logs a warning. Only the first update must match, or the application does not start.
- **JWT-SVIDs are validated locally:** the starter checks a JWT-SVID's signature, audience and expiry against the JWT bundles it watches on the Workload API, instead of calling the Workload API's `ValidateJWTSVID` for each token.

## Attacks the tests must stop

Each guarantee has tests that try to break it, against a running server where a request is involved, and on both servlet and WebFlux where both apply.

<!-- cols: 1,4 -->
| Guarantee | Attempts that must fail |
|-------------------|-----------------------------------------------------|
| [1](#spiffe-trust) | A certificate with an allowed SPIFFE ID from another CA the server trusts: with `client-auth=want` or `need` on a bundle that is not a SPIFFE bundle (`server.ssl.bundle`, a server-name bundle or the management port), the application must not start when it authorizes callers by SPIFFE ID or mixes bundles, and otherwise must identify no caller (`@SpiffePeer` `401`, Spring Security authenticates nobody); with `spiffe.enabled=false`, Spring Security must authenticate no workload. An X.509-SVID with two URI SANs; a federated partner's certificate, or JWT-SVID, with an ID of the local trust domain |
| [2](#rotation) | A caller outside `spiffe.ssl.allowed-ids` connecting during a rotation, on the lowest supported Spring Boot version of each line; a new connection and a resumed session from an authority that was removed, also when the update has no SVID matching the hint |
| [3](#fail-closed) | No client certificate on the main server with a SPIFFE bundle and `client-auth` unset, on Tomcat, Jetty and Reactor Netty; no client certificate, with `client-auth=want` and `*`; a request that no rule matches, with rules and `unmatched-requests` unset; an Actuator endpoint other than health, without an SVID |
| [4](#same-request) | `/api/admin/x` against a rule for `/admin/**` with `spring.mvc.servlet.path=/api`, where a rule for `/api/**` must stop startup; `/%61dmin/x`, `/admin;v=1/x`, `%2F` and `%2e%2e`; `POST` with `_method=DELETE` against a rule for `DELETE`; `HEAD` against a rule for `GET` |
| [5](#no-leaks) | A valid token from a caller that is not allowed, a token for another audience and a forged token: no response names an allowed ID, a pattern or an audience |
| [6](#outgoing) | A server whose SPIFFE ID is not allowed; a JWT-SVID for an `http://` URL without the opt-in |
| [7](#shared-host) | A socket in `/tmp`, at the path SPIRE uses by default, with no address configured |

## Report a vulnerability

Report a suspected vulnerability privately, as the [security policy](https://github.com/spiffe/spiffe-spring-boot/blob/main/SECURITY.md) explains.
