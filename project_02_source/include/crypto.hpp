#pragma once
#include <nlohmann/json.hpp>
#include <string>
#include <utility>

namespace crypto {
struct Sealed {
  std::string nonce;
  std::string ciphertext;
  std::string tag;
};
std::string random_bytes(std::size_t size);
std::string base64_encode(const std::string &input);
std::string base64_decode(const std::string &input);
Sealed aes_gcm_encrypt(const std::string &key, const std::string &plaintext);
std::string aes_gcm_decrypt(const std::string &key, const Sealed &sealed);
nlohmann::json sealed_to_json(const Sealed &sealed);
Sealed sealed_from_json(const nlohmann::json &value);
std::string password_hash(const std::string &password, const std::string &salt);
bool password_matches(const std::string &password, const std::string &salt,
                      const std::string &expected);
std::string issue_token(const std::string &username, const std::string &secret);
bool verify_token(const std::string &token, const std::string &secret,
                  std::string &username);
void generate_ecdh_keypair(const std::string &private_path,
                           const std::string &public_path,
                           const std::string &password);
nlohmann::json wrap_note_key(const std::string &note_key,
                             const std::string &recipient_public_der,
                             const std::string &share_id);
std::string unwrap_note_key(const nlohmann::json &bundle,
                            const std::string &private_pem,
                            const std::string &private_password,
                            const std::string &share_id);
std::string sha256_fingerprint(const std::string &public_key_der);
} // namespace crypto
