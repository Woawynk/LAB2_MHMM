#include "net_utils.hpp"
#include "crypto.hpp"

void send_json(httplib::Response &res, int status, const json &value) {
  res.status = status;
  res.set_content(value.dump(), "application/json; charset=utf-8");
}
void send_error(httplib::Response &res, int status, const std::string &message) {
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
bool valid_sealed(const json &value, std::size_t exact_ciphertext) {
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
bool auth_user(const httplib::Request &req, const std::string &secret, std::string &username) {
  const auto h = req.get_header_value("Authorization");
  const std::string prefix = "Bearer ";
  return h.rfind(prefix, 0) == 0 && crypto::verify_token(h.substr(prefix.size()), secret, username);
}
httplib::Headers auth_headers(const std::string &token) {
  if (token.empty())
    return {};
  return {{"Authorization", "Bearer " + token}};
}
json request_json(const std::string &base, const std::string &method, const std::string &path, const std::string &token, const json &body) {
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
  std::cout << "Response Error Code: " << static_cast<int>(result.error()) 
          << " (" << httplib::to_string(result.error()) << ")" << std::endl;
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