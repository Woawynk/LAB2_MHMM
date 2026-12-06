#include "net_utils.hpp"
#include "store.hpp"
#include "crypto.hpp"

#include <memory>
#include <stdexcept>

int run_server(const std::string &bind, int port, const std::string &database, const std::string &secret, const std::string &cert, const std::string &private_key) {
  if (secret.size() < 32)
    throw std::runtime_error("LAB2_JWT_SECRET must contain at least 32 bytes");
  Store store(database);
  std::unique_ptr<httplib::Server> server;
  if (!cert.empty() && !private_key.empty())
    server = std::make_unique<httplib::SSLServer>(cert.c_str(), private_key.c_str());
  else
    server = std::make_unique<httplib::Server>();
  server->set_payload_max_length(64ULL * 1024 * 1024);
  server->Post("/api/register", [&](const httplib::Request &req, httplib::Response &res) {
    try {
      json x;
      if (!parse_body(req, x)) {
        send_error(res, 400, "invalid JSON object");
        return;
      }
      const auto user = x.value("username", std::string{}),
                 pass = x.value("password", std::string{});
      if (user.size() < 3 || pass.size() < 10) {
        send_error(
            res, 400,
            "username must be at least 3 characters; password at least 10");
        return;
      }
      if (!store.register_user(user, pass)) {
        send_error(res, 409, "account already exists or input is invalid");
        return;
      }
      send_json(res, 201, {{"status", "registered"}});
    } catch (const std::exception &e) {
      send_error(res, 500, e.what());
    }
  });
  server->Post("/api/login",
        [&](const httplib::Request &req, httplib::Response &res) {
          try {
            json x;
            if (!parse_body(req, x)) {
              send_error(res, 400, "invalid JSON object");
              return;
            }
            const auto user = x.value("username", std::string{}),
                       pass = x.value("password", std::string{});
            if (!store.authenticate(user, pass)) {
              send_error(res, 401, "invalid username or password");
              return;
            }
            send_json(res, 200,
                        {{"token", crypto::issue_token(user, secret)},
                          {"expires_in", "12h"}});
          } catch (const std::exception &e) {
            send_error(res, 500, e.what());
          }
        });
  server->Post("/api/notes", 
        [&](const httplib::Request &req, httplib::Response &res) {
          try {
            std::string user;
            if (!auth_user(req, secret, user)) {
              send_error(res, 401, "valid bearer token required");
              return;
            }
            json x;
            if (!parse_body(req, x) || !x.contains("ciphertext") ||
              !x["ciphertext"].is_object() || !valid_sealed(x["ciphertext"])) {
              send_error(res, 400, "valid AES-GCM ciphertext envelope required");
              return;
            }
            auto id = store.add_note(user, x["ciphertext"].dump());
            send_json(res, 201, {{"id", id}});
          } catch (const std::exception &e) {
            send_error(res, 500, e.what());
          }
        });
  server->Get("/api/notes",
        [&](const httplib::Request &req, httplib::Response &res) {
          try {
            std::string user;
            if (!auth_user(req, secret, user)) {
              send_error(res, 401, "valid bearer token required");
              return;
            }
            send_json(res, 200, store.list_notes(user));
          } catch (const std::exception &e) {
            send_error(res, 500, e.what());
          }
        });
  server->Get(R"(/api/notes/([A-Za-z0-9_-]+))", 
        [&](const httplib::Request &req, httplib::Response &res) {
          try {
            std::string user;
            if (!auth_user(req, secret, user)) {
              send_error(res, 401, "valid bearer token required");
              return;
            }
            auto encrypted = store.get_note(user, req.matches[1]);
            if (!encrypted) {
              send_error(res, 404, "note not found");
              return;
            }
            send_json(res, 200, {{"ciphertext", json::parse(*encrypted)}});
          } catch (const std::exception &e) {
            send_error(res, 500, e.what());
          }
        });
  server->Delete(R"(/api/notes/([A-Za-z0-9_-]+))",
        [&](const httplib::Request &req, httplib::Response &res) {
          try {
            std::string user;
            if (!auth_user(req, secret, user)) {
              send_error(res, 401, "valid bearer token required");
              return;
            }
            if (!store.delete_note(user, req.matches[1])) {
              send_error(res, 404, "note not found");
              return;
            }
            res.status = 204;
          } catch (const std::exception &e) {
            send_error(res, 500, e.what());
          }
        });
  server->Post(R"(/api/notes/([A-Za-z0-9_-]+)/share)",
      [&](const httplib::Request &req, httplib::Response &res) {
        try {
          std::string user;
          if (!auth_user(req, secret, user)) {
            send_error(res, 401, "valid bearer token required");
            return;
          }
          json x;
          if (!parse_body(req, x) || !x.contains("minutes") ||
              !x["minutes"].is_number_integer() || !x.contains("wrapped_key") ||
              !x["wrapped_key"].is_object()) {
            send_error(res, 400, "minutes and wrapped_key are required");
            return;
          }
          const int minutes = x["minutes"].get<int>();
          const auto &bundle = x["wrapped_key"];
          if (minutes < 1 || minutes > 10080) {
            send_error(res, 400, "minutes must be in range 1..10080");
            return;
          }
          if (!valid_wrapped_key(bundle)) {
            send_error(res, 400, "invalid ECDH wrapped-key bundle");
            return;
          }
          auto share =
              store.create_share(user, req.matches[1], minutes, bundle.dump());
          if (!share) {
            send_error(res, 404, "note not found");
            return;
          }
          send_json(res, 201,
                    {{"id", *share},
                     {"url", "/api/share/" + *share},
                     {"expires_in_minutes", minutes}});
        } catch (const std::exception &e) {
          send_error(res, 500, e.what());
        }
      });
  server->Get(R"(/api/share/([A-Za-z0-9_-]+))",
              [&](const httplib::Request &req, httplib::Response &res) {
                try {
                  auto [status, data] = store.get_share(req.matches[1]);
                  if (status == 0) {
                    send_error(res, 404, "share not found");
                    return;
                  }
                  if (status == 2) {
                    send_error(res, 410, "share expired");
                    return;
                  }
                  send_json(res, 200, data);
                } catch (const std::exception &e) {
                  send_error(res, 500, e.what());
                }
              });
  server->Delete(R"(/api/share/([A-Za-z0-9_-]+))",
                 [&](const httplib::Request &req, httplib::Response &res) {
                   try {
                     std::string user;
                     if (!auth_user(req, secret, user)) {
                       send_error(res, 401, "valid bearer token required");
                       return;
                     }
                     if (!store.revoke_share(user, req.matches[1])) {
                       send_error(res, 404, "share not found");
                       return;
                     }
                     res.status = 204;
                   } catch (const std::exception &e) {
                     send_error(res, 500, e.what());
                   }
                 });
  std::cout << "Listening on " << (cert.empty() ? "http://" : "https://")
            << bind << ":" << port << "; database: " << database << "\n";
  if (!server->listen(bind, port))
    throw std::runtime_error("HTTP server failed to listen");
  return 0;
}