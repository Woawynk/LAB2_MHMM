#include "app.hpp"
#include "crypto.hpp"
#include "store.hpp"
#include <fstream>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <nlohmann/json.hpp>
#include <stdexcept>
#ifdef _WIN32
#include <conio.h>
#endif

using nlohmann::json;
namespace {
std::string prompt_password(const std::string &prompt) {
  std::cout << prompt << std::flush;
#ifdef _WIN32
  std::string value;
  for (;;) {
    const int ch = _getch();
    if (ch == '\r' || ch == '\n')
      break;
    if ((ch == '\b' || ch == 127) && !value.empty())
      value.pop_back();
    else if (ch >= 32 && ch <= 126)
      value.push_back(static_cast<char>(ch));
  }
  std::cout << "\n";
  return value;
#else
  std::string value;
  std::getline(std::cin, value);
  return value;
#endif
}
void send_json(httplib::Response &res, int status, const json &value) {
  res.status = status;
  res.set_content(value.dump(), "application/json; charset=utf-8");
}
void send_error(httplib::Response &res, int status,
                const std::string &message) {
  send_json(res, status, {{"error", message}});
}
bool parse_body(const httplib::Request &req, json &out) {
  try {
    out = json::parse(req.body);
    return out.is_object();
  } catch (...) {
    return false;
  }
}
bool valid_sealed(const json &value, std::size_t exact_ciphertext = 0) {
  try {
    const auto s = crypto::sealed_from_json(value);
    return s.nonce.size() == 12 && s.tag.size() == 16 &&
           (exact_ciphertext == 0 || s.ciphertext.size() == exact_ciphertext);
  } catch (...) {
    return false;
  }
}
bool valid_wrapped_key(const json &value) {
  try {
    if (!value.is_object() || !value.contains("ephemeral_public_key") ||
        !value["ephemeral_public_key"].is_string() || !valid_sealed(value, 32))
      return false;
    const auto der =
        crypto::base64_decode(value["ephemeral_public_key"].get<std::string>());
    return !der.empty() && der.size() <= 4096;
  } catch (...) {
    return false;
  }
}
bool auth_user(const httplib::Request &req, const std::string &secret,
               std::string &username) {
  const auto h = req.get_header_value("Authorization");
  const std::string prefix = "Bearer ";
  return h.rfind(prefix, 0) == 0 &&
         crypto::verify_token(h.substr(prefix.size()), secret, username);
}
std::string read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in)
    throw std::runtime_error("cannot open file: " + path);
  return std::string(std::istreambuf_iterator<char>(in), {});
}
void write_file(const std::string &path, const std::string &bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out)
    throw std::runtime_error("cannot create file: " + path);
  out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  if (!out)
    throw std::runtime_error("cannot write file: " + path);
}
void save_secret(const std::string &path, const std::string &secret) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out)
    throw std::runtime_error("cannot write key file");
  out << crypto::base64_encode(secret) << "\n";
  if (!out)
    throw std::runtime_error("cannot write key file");
}
std::string load_secret(const std::string &path) {
  auto s = read_file(path);
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r'))
    s.pop_back();
  return crypto::base64_decode(s);
}
httplib::Headers auth_headers(const std::string &token) {
  return {{"Authorization", "Bearer " + token}};
}
json request_json(const std::string &base, const std::string &method,
                  const std::string &path, const std::string &token,
                  const json &body = json::object()) {
  httplib::Client cli(base);
  cli.set_connection_timeout(5, 0);
  cli.set_read_timeout(60, 0);
  cli.set_write_timeout(60, 0);
  auto headers = auth_headers(token);
  httplib::Result result;
  if (method == "GET")
    result = cli.Get(path.c_str(), headers);
  else if (method == "POST")
    result = cli.Post(path.c_str(), headers, body.dump(), "application/json");
  else if (method == "DELETE")
    result = cli.Delete(path.c_str(), headers);
  else
    throw std::runtime_error("unsupported HTTP method");
  if (!result)
    throw std::runtime_error("server connection failed");
  if (result->status < 200 || result->status >= 300) {
    std::string message = "HTTP " + std::to_string(result->status);
    try {
      message +=
          " - " + json::parse(result->body).value("error", std::string{});
    } catch (...) {
    }
    throw std::runtime_error(message);
  }
  if (result->body.empty())
    return json::object();
  return json::parse(result->body);
}
std::string need(const std::vector<std::string> &a, std::size_t i,
                 const char *what) {
  if (a.size() <= i)
    throw std::runtime_error(std::string("missing ") + what);
  return a[i];
}
void usage() {
  std::cout
      << "lab2 commands:\n"
      << "  server [bind=127.0.0.1] [port=8080] [db=lab2.sqlite] [cert.pem "
         "key.pem]\n"
      << "  register <base-url> <username>\n  login <base-url> <username>\n"
      << "  keygen <private.pem> <public.der>\n"
      << "  upload <base-url> <token> <input-file> <note-key-file>\n"
      << "  list <base-url> <token>\n  download <base-url> <token> <note-id> "
         "<note-key-file> <output-file>\n"
      << "  share <base-url> <token> <note-id> <note-key-file> "
         "<recipient-public.der> <minutes>\n"
      << "  open-share <base-url> <share-id> <recipient-private.pem> "
         "<output-file>\n"
      << "  revoke <base-url> <token> <share-id>\n  delete <base-url> <token> "
         "<note-id>\n";
}
} // namespace
int run_server(const std::string &bind, int port, const std::string &database,
               const std::string &secret, const std::string &cert,
               const std::string &private_key) {
  if (secret.size() < 32)
    throw std::runtime_error("LAB2_JWT_SECRET must contain at least 32 bytes");
  Store store(database);
  std::unique_ptr<httplib::Server> server;
  if (!cert.empty() && !private_key.empty())
    server =
        std::make_unique<httplib::SSLServer>(cert.c_str(), private_key.c_str());
  else
    server = std::make_unique<httplib::Server>();
  server->set_payload_max_length(64ULL * 1024 * 1024);
  server->Post("/api/register", [&](const httplib::Request &req,
                                    httplib::Response &res) {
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
  server->Post(
      "/api/notes", [&](const httplib::Request &req, httplib::Response &res) {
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
  server->Get(R"(/api/notes/([A-Za-z0-9_-]+))", [&](const httplib::Request &req,
                                                    httplib::Response &res) {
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
  server->Post(
      R"(/api/notes/([A-Za-z0-9_-]+)/share)",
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
int run_cli(const std::vector<std::string> &a) {
  if (a.empty()) {
    usage();
    return 2;
  }
  const auto &cmd = a[0];
  if (cmd == "register") {
    const auto pass = prompt_password("New password (10+ characters): ");
    if (pass.size() < 10)
      throw std::runtime_error("password must be at least 10 characters");
    const auto confirm = prompt_password("Confirm password: ");
    if (pass != confirm)
      throw std::runtime_error("passwords do not match");
    auto out = request_json(
        need(a, 1, "base URL"), "POST", "/api/register", "",
        {{"username", need(a, 2, "username")}, {"password", pass}});
    std::cout << out.dump(2) << "\n";
    return 0;
  }
  if (cmd == "login") {
    const auto pass = prompt_password("Password: ");
    auto out = request_json(
        need(a, 1, "base URL"), "POST", "/api/login", "",
        {{"username", need(a, 2, "username")}, {"password", pass}});
    std::cout << out.at("token").get<std::string>() << "\n";
    std::cerr << "Copy this token for authenticated commands. It expires in 12 "
                 "hours.\n";
    return 0;
  }
  if (cmd == "keygen") {
    const auto pass =
        prompt_password("Private-key password (10+ characters): ");
    if (pass.size() < 10)
      throw std::runtime_error(
          "private-key password must be at least 10 characters");
    const auto confirm = prompt_password("Confirm private-key password: ");
    if (pass != confirm)
      throw std::runtime_error("passwords do not match");
    const auto pubpath = need(a, 2, "public DER path");
    crypto::generate_ecdh_keypair(need(a, 1, "private PEM path"), pubpath,
                                  pass);
    std::cout << "Encrypted key pair created. Verify this fingerprint with the "
                 "recipient over a trusted channel:\n"
              << crypto::sha256_fingerprint(read_file(pubpath)) << "\n";
    return 0;
  }
  if (cmd == "upload") {
    const auto base = need(a, 1, "base URL"), token = need(a, 2, "token"),
               in = need(a, 3, "input file"),
               keypath = need(a, 4, "key output file");
    const auto key = crypto::random_bytes(32);
    auto envelope =
        crypto::sealed_to_json(crypto::aes_gcm_encrypt(key, read_file(in)));
    auto result = request_json(base, "POST", "/api/notes", token,
                               {{"ciphertext", envelope}});
    save_secret(keypath, key);
    std::cout << "Note ID: " << result.at("id")
              << "\nKey saved locally to: " << keypath << "\n";
    return 0;
  }
  if (cmd == "list") {
    std::cout << request_json(need(a, 1, "base URL"), "GET", "/api/notes",
                              need(a, 2, "token"))
                     .dump(2)
              << "\n";
    return 0;
  }
  if (cmd == "download") {
    const auto base = need(a, 1, "base URL"), token = need(a, 2, "token"),
               id = need(a, 3, "note ID"), keypath = need(a, 4, "key file"),
               outpath = need(a, 5, "output file");
    auto data = request_json(base, "GET", "/api/notes/" + id, token);
    auto key = load_secret(keypath);
    auto plain = crypto::aes_gcm_decrypt(
        key, crypto::sealed_from_json(data.at("ciphertext")));
    write_file(outpath, plain);
    std::cout << "Decrypted file written to " << outpath << "\n";
    return 0;
  }
  if (cmd == "share") {
    const auto base = need(a, 1, "base URL"), token = need(a, 2, "token"),
               id = need(a, 3, "note ID"),
               keypath = need(a, 4, "note key file"),
               pubpath = need(a, 5, "recipient public DER");
    const int minutes = std::stoi(need(a, 6, "minutes"));
    const auto wrapped =
        crypto::wrap_note_key(load_secret(keypath), read_file(pubpath), id);
    auto result =
        request_json(base, "POST", "/api/notes/" + id + "/share", token,
                     {{"minutes", minutes}, {"wrapped_key", wrapped}});
    std::cout << "Share URL: " << base << result.at("url").get<std::string>()
              << "\nExpires in " << minutes
              << " minutes. Recipient uses their private key to open it.\n";
    return 0;
  }
  if (cmd == "open-share") {
    const auto base = need(a, 1, "base URL"), id = need(a, 2, "share ID"),
               private_path = need(a, 3, "recipient private PEM"),
               outpath = need(a, 4, "output file");
    auto data = request_json(base, "GET", "/api/share/" + id, "");
    const auto key_password = prompt_password("Private-key password: ");
    auto note_key = crypto::unwrap_note_key(
        data.at("wrapped_key"), read_file(private_path), key_password,
        data.at("note_id").get<std::string>());
    auto plain = crypto::aes_gcm_decrypt(
        note_key, crypto::sealed_from_json(data.at("ciphertext")));
    write_file(outpath, plain);
    std::cout << "Shared file decrypted to " << outpath << "\n";
    return 0;
  }
  if (cmd == "revoke") {
    request_json(need(a, 1, "base URL"), "DELETE",
                 "/api/share/" + need(a, 3, "share ID"), need(a, 2, "token"));
    std::cout << "Share revoked.\n";
    return 0;
  }
  if (cmd == "delete") {
    request_json(need(a, 1, "base URL"), "DELETE",
                 "/api/notes/" + need(a, 3, "note ID"), need(a, 2, "token"));
    std::cout << "Note deleted.\n";
    return 0;
  }
  usage();
  return 2;
}
