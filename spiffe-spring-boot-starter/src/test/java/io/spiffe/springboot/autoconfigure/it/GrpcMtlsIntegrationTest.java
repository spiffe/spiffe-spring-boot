package io.spiffe.springboot.autoconfigure.it;

import io.grpc.BindableService;
import io.grpc.CallOptions;
import io.grpc.ChannelCredentials;
import io.grpc.ClientCall;
import io.grpc.Grpc;
import io.grpc.InsecureChannelCredentials;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.ServerCall;
import io.grpc.ServerServiceDefinition;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.TlsChannelCredentials;
import io.grpc.stub.ClientCalls;
import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.event.EventListener;
import org.springframework.grpc.client.GrpcChannelFactory;
import org.springframework.grpc.server.lifecycle.GrpcServerStartedEvent;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Spring Boot's gRPC server and client on the {@code spiffe} SSL bundle: mTLS by SPIFFE ID, the bundle's allow-list at
 * the handshake, and SVID rotation without a restart.
 */
@SpringBootTest(classes = { MtlsTestApplication.class, GrpcMtlsIntegrationTest.PeerService.class },
        properties = { "spring.main.web-application-type=none", "spring.grpc.server.port=0",
                "spring.grpc.server.ssl.bundle=spiffe", "spring.grpc.server.ssl.client-auth=require",
                "spring.grpc.client.channel.default.ssl.bundle=spiffe",
                "spiffe.ssl.allowed-ids=" + AbstractMtlsServerTest.BOB + "," + MtlsTestApplication.SERVER_ID,
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class GrpcMtlsIntegrationTest {

    private static final MethodDescriptor<String, String> WHOAMI = MethodDescriptor.<String, String>newBuilder()
            .setType(MethodDescriptor.MethodType.UNARY)
            .setFullMethodName("spiffe.test.Peer/WhoAmI")
            .setRequestMarshaller(new Utf8())
            .setResponseMarshaller(new Utf8())
            .build();

    @Autowired
    PeerService service;

    @Autowired
    TestIdentitySource serverIdentity;

    @Autowired
    GrpcChannelFactory channels;

    private final TestIdentitySource bob = new TestIdentitySource(MtlsTestApplication.PKI, AbstractMtlsServerTest.BOB);

    private final TestIdentitySource carol = new TestIdentitySource(MtlsTestApplication.PKI,
            AbstractMtlsServerTest.CAROL);

    @Test
    @DisplayName("a client on the spiffe bundle gets through, and the server sees its SPIFFE ID")
    void springClient() {
        ManagedChannel channel = this.channels.createChannel(target());
        try {
            Call call = call(channel);
            assertThat(call.peer()).isEqualTo(MtlsTestApplication.SERVER_ID);
            assertThat(SpiffeCertificates.spiffeId(call.serverCertificate()))
                    .contains(SpiffeId.parse(MtlsTestApplication.SERVER_ID));
        } finally {
            channel.shutdownNow();
        }
    }

    @Test
    @DisplayName("an allowed caller's SPIFFE ID reaches the service")
    void allowedCaller() {
        assertThat(call(credentials(this.bob, true)).peer()).isEqualTo(AbstractMtlsServerTest.BOB);
    }

    @Test
    @DisplayName("spiffe.ssl.allowed-ids refuses a valid SVID that is not on the list at the handshake")
    void disallowedCaller() {
        int calls = this.service.calls();
        assertThatThrownBy(() -> call(credentials(this.carol, true))).isInstanceOf(StatusRuntimeException.class)
                .extracting(ex -> ((StatusRuntimeException) ex).getStatus().getCode())
                .isEqualTo(Status.Code.UNAVAILABLE);
        assertThat(this.service.calls()).isEqualTo(calls);
    }

    @Test
    @DisplayName("a client with no SVID cannot complete the handshake when client-auth=require")
    void noClientCertificate() {
        int calls = this.service.calls();
        assertThatThrownBy(() -> call(credentials(this.bob, false))).isInstanceOf(StatusRuntimeException.class);
        assertThatThrownBy(() -> call(InsecureChannelCredentials.create()))
                .isInstanceOf(StatusRuntimeException.class);
        assertThat(this.service.calls()).isEqualTo(calls);
    }

    @Test
    @DisplayName("SVID rotation reaches the running server, and the allow-list still applies after it")
    void rotation() {
        BigInteger before = call(credentials(this.bob, true)).serverCertificate().getSerialNumber();
        X509Snapshot rotated = this.serverIdentity.rotate();
        await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).untilAsserted(() -> assertThat(
                call(credentials(this.bob, true)).serverCertificate().getSerialNumber())
                .isEqualTo(rotated.leaf().getSerialNumber()).isNotEqualTo(before));

        assertThatThrownBy(() -> call(credentials(this.carol, true))).isInstanceOf(StatusRuntimeException.class);
    }

    private String target() {
        return "localhost:" + this.service.port();
    }

    private static ChannelCredentials credentials(TestIdentitySource identity, boolean presentSvid) {
        TlsChannelCredentials.Builder builder = TlsChannelCredentials.newBuilder()
                .trustManager(new SpiffeTrustManager(identity, SpiffeIdMatcher.any()));
        return presentSvid ? builder.keyManager(new SpiffeKeyManager(identity)).build() : builder.build();
    }

    // A new channel per call, so each call makes a full handshake.
    private Call call(ChannelCredentials credentials) {
        ManagedChannel channel = Grpc.newChannelBuilder(target(), credentials).build();
        try {
            return call(channel);
        } finally {
            channel.shutdownNow();
        }
    }

    private static Call call(ManagedChannel channel) {
        ClientCall<String, String> call = channel.newCall(WHOAMI, CallOptions.DEFAULT.withDeadlineAfter(5,
                TimeUnit.SECONDS));
        String peer = ClientCalls.blockingUnaryCall(call, "");
        SSLSession session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
        try {
            return new Call(peer, (X509Certificate) session.getPeerCertificates()[0]);
        } catch (SSLPeerUnverifiedException ex) {
            throw new IllegalStateException(ex);
        }
    }

    record Call(String peer, X509Certificate serverCertificate) {
    }

    /** Answers each call with the SPIFFE ID of the caller's certificate, and records the server's port. */
    @TestConfiguration(proxyBeanMethods = false)
    static class PeerService {

        private volatile int port;

        private final AtomicInteger calls = new AtomicInteger();

        int port() {
            return this.port;
        }

        int calls() {
            return this.calls.get();
        }

        @EventListener
        void started(GrpcServerStartedEvent event) {
            this.port = event.getPort();
        }

        @Bean
        BindableService peerService() {
            ServerServiceDefinition definition = ServerServiceDefinition.builder("spiffe.test.Peer")
                    .addMethod(WHOAMI, this::whoAmI)
                    .build();
            return () -> definition;
        }

        private ServerCall.Listener<String> whoAmI(ServerCall<String, String> call, Metadata headers) {
            this.calls.incrementAndGet();
            call.request(1);
            return new ServerCall.Listener<>() {
                @Override
                public void onMessage(String message) {
                    SSLSession session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
                    try {
                        X509Certificate caller = (X509Certificate) session.getPeerCertificates()[0];
                        call.sendHeaders(new Metadata());
                        call.sendMessage(SpiffeCertificates.spiffeId(caller).map(SpiffeId::toString).orElse(""));
                        call.close(Status.OK, new Metadata());
                    } catch (SSLPeerUnverifiedException ex) {
                        call.close(Status.UNAUTHENTICATED, new Metadata());
                    }
                }
            };
        }
    }

    private static final class Utf8 implements MethodDescriptor.Marshaller<String> {

        @Override
        public InputStream stream(String value) {
            return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public String parse(InputStream stream) {
            try {
                return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException ex) {
                throw new UncheckedIOException(ex);
            }
        }
    }
}
