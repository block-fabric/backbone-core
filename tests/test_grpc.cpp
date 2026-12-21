// gRPC client retry rules: non-idempotent calls are never re-sent.
#include "test.h"

#include <bt/grpc.h>

#include <atomic>
#include <thread>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
// A TCP server that reads whatever a client sends (preface + request) and then closes
// without answering: the request has reached the server but no response comes back.
struct BlackHole {
    int fd = -1;
    uint16_t port = 0;
    std::atomic<int> accepted{0};
    std::atomic<bool> stop{false};
    std::thread thr;
    BlackHole()
    {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(fd, (sockaddr*)&a, sizeof(a));
        socklen_t l = sizeof(a);
        getsockname(fd, (sockaddr*)&a, &l);
        port = ntohs(a.sin_port);
        listen(fd, 8);
        thr = std::thread([this] {
            while (!stop) {
                int c = accept(fd, nullptr, nullptr);
                if (c < 0) return;
                accepted++;
                char buf[4096];
                // read until the client has sent a HEADERS frame's worth of bytes
                ssize_t total = 0;
                for (int i = 0; i < 20 && total < 60; i++) {
                    ssize_t n = recv(c, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    total += n;
                }
                close(c);
            }
        });
    }
    ~BlackHole()
    {
        stop = true;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        thr.join();
    }
};
} // namespace

TEST(grpc_non_idempotent_not_retried)
{
    BlackHole srv;
    bt::grpc::Channel ch("http://127.0.0.1:" + std::to_string(srv.port));
    bt::Bytes resp;
    auto s = ch.call("/cusf.mainchain.v1.WalletService/CreateDepositTransaction", {}, resp, 5000, false);
    CHECK(!s.ok());
    CHECK_EQ(ch.requests_sent(), uint64_t(1));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK_EQ(srv.accepted.load(), 1);
}

TEST(grpc_idempotent_retried_once)
{
    BlackHole srv;
    bt::grpc::Channel ch("http://127.0.0.1:" + std::to_string(srv.port));
    bt::Bytes resp;
    auto s = ch.call("/cusf.mainchain.v1.ValidatorService/GetChainTip", {}, resp, 5000, true);
    CHECK(!s.ok());
    CHECK_EQ(ch.requests_sent(), uint64_t(2));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK_EQ(srv.accepted.load(), 2);
}

TEST(grpc_connect_failure_sends_nothing)
{
    bt::grpc::Channel ch("http://127.0.0.1:1"); // nothing listens on port 1
    bt::Bytes resp;
    auto s = ch.call("/cusf.mainchain.v1.WalletService/CreateNewAddress", {}, resp, 2000, false);
    CHECK(!s.ok());
    CHECK_EQ(ch.requests_sent(), uint64_t(0));
}

// ------------------------------------------------------------------ https: which roots are trusted
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace {
struct Cert {
    EVP_PKEY* key = nullptr;
    X509* x = nullptr;
    ~Cert()
    {
        X509_free(x);
        EVP_PKEY_free(key);
    }
};

void ext(X509* x, X509* issuer, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, x, nullptr, nullptr, 0);
    X509_EXTENSION* e = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
}

/** A CA (issuer == nullptr) or a server certificate for "localhost" signed by `issuer`. */
std::unique_ptr<Cert> make_cert(const char* cn, const Cert* issuer)
{
    auto c = std::make_unique<Cert>();
    c->key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    c->x = X509_new();
    X509_set_version(c->x, 2);
    static long serial = 1;
    ASN1_INTEGER_set(X509_get_serialNumber(c->x), serial++);
    X509_gmtime_adj(X509_getm_notBefore(c->x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(c->x), 3600);
    X509_set_pubkey(c->x, c->key);
    X509_NAME* n = X509_get_subject_name(c->x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char*)cn, -1, -1, 0);
    X509_set_issuer_name(c->x, issuer ? X509_get_subject_name(issuer->x) : n);
    X509* is = issuer ? issuer->x : c->x;
    if (!issuer) {
        ext(c->x, is, NID_basic_constraints, "critical,CA:TRUE");
        ext(c->x, is, NID_key_usage, "critical,keyCertSign,cRLSign");
    } else {
        ext(c->x, is, NID_basic_constraints, "critical,CA:FALSE");
        ext(c->x, is, NID_subject_alt_name, "DNS:localhost");
        ext(c->x, is, NID_ext_key_usage, "serverAuth");
    }
    X509_sign(c->x, issuer ? issuer->key : c->key, EVP_sha256());
    return c;
}

std::string write_pem(const std::string& path, const Cert& c)
{
    FILE* f = std::fopen(path.c_str(), "wb");
    PEM_write_X509(f, c.x);
    std::fclose(f);
    return path;
}

/** A TLS server (ALPN h2) on loopback presenting `cert`; counts completed handshakes, then closes. */
struct TlsServer {
    SSL_CTX* ctx = nullptr;
    int fd = -1;
    uint16_t port = 0;
    std::atomic<int> handshakes{0};
    std::atomic<bool> stop{false};
    std::thread thr;
    explicit TlsServer(const Cert& cert)
    {
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx, cert.x);
        SSL_CTX_use_PrivateKey(ctx, cert.key);
        SSL_CTX_set_alpn_select_cb(
            ctx,
            [](SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char*, unsigned, void*) {
                *out = (const unsigned char*)"h2";
                *outlen = 2;
                return SSL_TLSEXT_ERR_OK;
            },
            nullptr);
        fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(fd, (sockaddr*)&a, sizeof(a));
        socklen_t l = sizeof(a);
        getsockname(fd, (sockaddr*)&a, &l);
        port = ntohs(a.sin_port);
        listen(fd, 8);
        thr = std::thread([this] {
            while (!stop) {
                int c = accept(fd, nullptr, nullptr);
                if (c < 0) return;
                SSL* s = SSL_new(ctx);
                SSL_set_fd(s, c);
                if (SSL_accept(s) == 1) handshakes++;
                SSL_free(s);
                close(c);
            }
        });
    }
    ~TlsServer()
    {
        stop = true;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        thr.join();
        SSL_CTX_free(ctx);
    }
};

bt::grpc::Status https_call(uint16_t port, const std::string& ca)
{
    bt::grpc::Channel ch("https://localhost:" + std::to_string(port), ca);
    bt::Bytes resp;
    return ch.call("/cusf.mainchain.v1.ValidatorService/GetChainTip", {}, resp, 3000, false);
}
} // namespace

TEST(grpc_https_ca_file_is_the_only_root)
{
    // --mainchain-grpc-ca-cert pins the mainchain to that CA: a server whose certificate another CA signed is refused,
    // even when that CA is one of the system's roots (here: SSL_CERT_FILE, read by the system default paths).
    auto dir = std::filesystem::temp_directory_path() / ("bt-grpc-ca-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    auto ca_a = make_cert("Test CA A", nullptr), ca_b = make_cert("Test CA B", nullptr);
    auto srv_a = make_cert("localhost", ca_a.get()), srv_b = make_cert("localhost", ca_b.get());
    std::string pem_a = write_pem((dir / "a.pem").string(), *ca_a), pem_b = write_pem((dir / "b.pem").string(), *ca_b);
    const char* old = std::getenv("SSL_CERT_FILE");
    std::string saved = old ? old : "";
    ::setenv("SSL_CERT_FILE", pem_b.c_str(), 1);
    {
        TlsServer by_b(*srv_b);
        // no CA file: the system roots, here CA B: the handshake completes
        https_call(by_b.port, "");
        CHECK_EQ(by_b.handshakes.load(), 1);
        // pinned to CA A: B's certificate is refused although B is a system root
        auto s = https_call(by_b.port, pem_a);
        CHECK(!s.ok());
        CHECK(s.message.find("TLS handshake failed") != std::string::npos);
        CHECK_EQ(by_b.handshakes.load(), 1);
    }
    {
        TlsServer by_a(*srv_a);
        https_call(by_a.port, pem_a); // pinned to CA A, served by A: accepted
        CHECK_EQ(by_a.handshakes.load(), 1);
        auto s = https_call(by_a.port, (dir / "missing.pem").string()); // an unreadable CA file: no fall back
        CHECK(!s.ok());
        CHECK(s.message.find("cannot read the CA certificate") != std::string::npos);
        CHECK_EQ(by_a.handshakes.load(), 1);
    }
    if (old)
        ::setenv("SSL_CERT_FILE", saved.c_str(), 1);
    else
        ::unsetenv("SSL_CERT_FILE");
    std::filesystem::remove_all(dir);
}
