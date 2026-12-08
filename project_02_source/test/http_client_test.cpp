#include "net_utils.hpp"

#include <atomic>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
void require(bool condition, const char *message) {
  if (!condition)
    throw std::runtime_error(message);
}

class RunningServer {
public:
  explicit RunningServer(httplib::Server &server) : server_(server) {
    port_ = server_.bind_to_any_port("127.0.0.1");
    require(port_ > 0, "could not bind test HTTP server");

    thread_ = std::thread([this] { server_.listen_after_bind(); });
    for (int attempt = 0; attempt < 100 && !server_.is_running(); ++attempt)
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    if (!server_.is_running()) {
      server_.stop();
      thread_.join();
      throw std::runtime_error("test HTTP server did not start");
    }
  }

  ~RunningServer() {
    server_.stop();
    if (thread_.joinable())
      thread_.join();
  }

  int port() const { return port_; }

private:
  httplib::Server &server_;
  int port_ = 0;
  std::thread thread_;
};
} // namespace

int main() {
  try {
    httplib::Server server;
    std::atomic<bool> register_received_without_auth{false};
    std::atomic<bool> notes_received_with_auth{false};

    server.Post("/api/register", [&](const httplib::Request &req,
                                     httplib::Response &res) {
      register_received_without_auth = !req.has_header("Authorization");
      const auto body = nlohmann::json::parse(req.body);
      if (body.value("username", std::string{}) != "demo") {
        res.status = 400;
        return;
      }
      res.status = 201;
      res.set_content(R"({"status":"registered"})", "application/json");
    });

    server.Get(
        "/api/notes", [&](const httplib::Request &req, httplib::Response &res) {
          notes_received_with_auth =
              req.get_header_value("Authorization") == "Bearer test-token";
          res.status = 200;
          res.set_content(R"([])", "application/json");
        });

    RunningServer running(server);
    const auto base = "http://127.0.0.1:" + std::to_string(running.port());

    const auto registered =
        request_json(base, "POST", "/api/register", "",
                     {{"username", "demo"}, {"password", "test-password"}});
    require(registered.value("status", std::string{}) == "registered",
            "registration request did not return its JSON response");
    require(register_received_without_auth,
            "unauthenticated registration included an Authorization header");

    request_json(base, "GET", "/api/notes", "test-token");
    require(notes_received_with_auth,
            "authenticated request did not include its Bearer token");

    std::cout << "HTTP client registration/authentication test passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "HTTP client test failed: " << error.what() << '\n';
    return 1;
  }
}
