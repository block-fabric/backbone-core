// Copyright (c) 2026 The Backbone developers
// Distributed under the MIT software license.
//
// JSON-RPC 2.0 over HTTP/1.1, shaped like jsonrpsee's server (what the LayerTwo nodes
// use): POST with a single or batch request, positional or named params, -32601 for
// unknown methods, -32602 for bad params, -32700 for parse errors, application errors
// with code -1.
//
// Hardening (policy; their node uses tower_http CorsLayer::permissive and no auth):
//  * no CORS headers unless an origin is explicitly allowed (Options::allowed_origins);
//    a request carrying any other Origin is refused (403), so web pages cannot drive the
//    unauthenticated wallet methods (CSRF);
//  * the Host header must name loopback, the bind address or an allowed host (403
//    otherwise), against DNS rebinding;
//  * POST bodies must be application/json (415 otherwise, as jsonrpsee does);
//  * binding a non-loopback address needs Options::allow_external.
// Their own clients (BitWindow/orchestrator, thunder-cli, dc-hub) talk to 127.0.0.1 with
// JSON bodies and no Origin, so they are unaffected.
#pragma once

#include <univalue.h>

#include <atomic>
#include <functional>
#include <map>
#include <optional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace bt::jsonrpc {

struct RpcError : std::runtime_error {
    int code;
    std::optional<std::string> data; // the error object's "data" (jsonrpsee: the serde error of a bad param)
    /** The parameter value (inside the handler's Params) the error is about: the server then adds serde_json's
     *  " at line L column C" of that value in the request's params text, as jsonrpsee's data says. */
    const UniValue* at = nullptr;
    RpcError(int c, const std::string& m, std::optional<std::string> d = std::nullopt, const UniValue* where = nullptr)
        : std::runtime_error(m), code(c), data(std::move(d)), at(where) {}
};
/** Application error, as their custom_err (code -1). */
inline RpcError app_error(const std::string& m) { return RpcError(-1, m); }
/** A parameter that does not parse: jsonrpsee's -32602 "Invalid params" with the cause as "data". */
inline RpcError invalid_params(const std::string& m, const UniValue* at = nullptr) { return RpcError(-32602, "Invalid params", m, at); }

/** Parameters normalised to positional order. Missing optional params are null. */
struct Params {
    std::vector<UniValue> v;
    const UniValue& operator[](size_t i) const;
    size_t size() const { return v.size(); }
};

using Handler = std::function<UniValue(const Params&)>;

struct Options {
    /** Cookie bearer auth (truthcoin-dc v1 app/rpc_auth.rs): a request whose
     *  `Authorization: Bearer <token>` matches is authenticated; a call to a method in
     *  `guarded` without it gets error -32001 `unauthorized_message`. Others stay open. */
    std::optional<std::string> bearer_token;
    std::vector<std::string> guarded;
    std::string unauthorized_message = "unauthorized";
    std::vector<std::string> allowed_origins; // exact Origin values, or "*"
    std::vector<std::string> allowed_hosts;   // extra Host header names
    bool allow_external = false;              // permit a non-loopback bind
    size_t max_body = 64 * 1024 * 1024;
};

class Server {
public:
    Options options;
    /** names: parameter names in order (for named-param calls); required: how many must be present. */
    void add(const std::string& method, std::vector<std::string> names, size_t required, Handler h);
    bool has(const std::string& method) const { return methods_.count(method) > 0; }
    std::vector<std::string> methods() const;
    /** Process one HTTP body; returns the response body ("" for notifications only).
     *  authenticated: the request carried the bearer token (always true without one). */
    std::string handle(const std::string& body, bool authenticated = true);

    bool listen(const std::string& ip, uint16_t port, std::string& err);
    void stop();
    ~Server() { stop(); }

private:
    struct Method {
        std::vector<std::string> names;
        size_t required;
        Handler h;
    };
    std::map<std::string, Method> methods_;
    /** raw_params: the request's raw params text, asked for only when a parameter error needs its position. */
    UniValue call(const UniValue& req, const std::function<std::string_view()>& raw_params = {}, bool authenticated = true);
    std::atomic<bool> running_{false};
    intptr_t fd_ = -1;
    std::thread thr_;
    void serve(intptr_t c);
    std::string bind_ip_;

public:
    /** HTTP request handling, exposed for tests: returns the full HTTP response. */
    std::string http(const std::string& method, const std::map<std::string, std::string>& headers, const std::string& body);
};

/** Minimal blocking JSON-RPC client (for <chain>-cli and tests). */
UniValue call(const std::string& host, uint16_t port, const std::string& method, const UniValue& params, std::string& err);
/** The same with `Authorization: Bearer <token>` (empty token: none). */
UniValue call(const std::string& host, uint16_t port, const std::string& method, const UniValue& params, std::string& err, const std::string& bearer);

} // namespace bt::jsonrpc
