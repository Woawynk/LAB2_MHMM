#include "crypto.hpp"
#include <ctime>
#include <fstream>
#include <memory>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdexcept>
#include <vector>

namespace crypto {
namespace {
constexpr int kPbkdfRounds = 600000;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
void require(bool ok, const char *what) {
  if (!ok)
    throw std::runtime_error(what);
}
std::string hmac_sha256(const std::string &key, const std::string &value) {
  std::string out(EVP_MAX_MD_SIZE, '\0');
  unsigned int length = 0;
  require(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
               reinterpret_cast<const unsigned char *>(value.data()),
               value.size(), reinterpret_cast<unsigned char *>(out.data()),
               &length) != nullptr,
          "HMAC failed");
  out.resize(length);
  return out;
}
std::string join(const std::string &a, const std::string &b,
                 const std::string &c) {
  return a + "." + b + "." + c;
}
PkeyPtr make_ec_key() {
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
  require(ctx && EVP_PKEY_keygen_init(ctx.get()) > 0,
          "ECDH key generation init failed");
  require(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(),
                                                 NID_X9_62_prime256v1) > 0,
          "ECDH curve setup failed");
  EVP_PKEY *raw = nullptr;
  require(EVP_PKEY_keygen(ctx.get(), &raw) > 0, "ECDH key generation failed");
  return PkeyPtr(raw, EVP_PKEY_free);
}
std::string derive_shared(EVP_PKEY *private_key, EVP_PKEY *peer_key) {
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new(private_key, nullptr), EVP_PKEY_CTX_free);
  require(ctx && EVP_PKEY_derive_init(ctx.get()) > 0 &&
              EVP_PKEY_derive_set_peer(ctx.get(), peer_key) > 0,
          "ECDH setup failed");
  std::size_t size = 0;
  require(EVP_PKEY_derive(ctx.get(), nullptr, &size) > 0,
          "ECDH size query failed");
  std::string shared(size, '\0');
  require(EVP_PKEY_derive(ctx.get(),
                          reinterpret_cast<unsigned char *>(shared.data()),
                          &size) > 0,
          "ECDH derive failed");
  shared.resize(size);
  return shared;
}
std::string derive_wrap_key(const std::string &shared,
                            const std::string &share_id) {
  PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr),
                 EVP_PKEY_CTX_free);
  require(ctx && EVP_PKEY_derive_init(ctx.get()) > 0, "HKDF setup failed");
  require(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0,
          "HKDF digest setup failed");
  require(EVP_PKEY_CTX_set1_hkdf_salt(
              ctx.get(),
              reinterpret_cast<const unsigned char *>(share_id.data()),
              static_cast<int>(share_id.size())) > 0,
          "HKDF salt setup failed");
  require(EVP_PKEY_CTX_set1_hkdf_key(
              ctx.get(), reinterpret_cast<const unsigned char *>(shared.data()),
              static_cast<int>(shared.size())) > 0,
          "HKDF key setup failed");
  const std::string info = "Lab2 note-key wrap v1";
  require(EVP_PKEY_CTX_add1_hkdf_info(
              ctx.get(), reinterpret_cast<const unsigned char *>(info.data()),
              static_cast<int>(info.size())) > 0,
          "HKDF info setup failed");
  std::string key(32, '\0');
  std::size_t n = key.size();
  require(EVP_PKEY_derive(
              ctx.get(), reinterpret_cast<unsigned char *>(key.data()), &n) > 0,
          "HKDF derive failed");
  key.resize(n);
  return key;
}
} // namespace
std::string random_bytes(std::size_t size) {
  std::string out(size, '\0');
  require(RAND_bytes(reinterpret_cast<unsigned char *>(out.data()),
                     static_cast<int>(size)) == 1,
          "secure random generation failed");
  return out;
}
std::string base64_encode(const std::string &input) {
  if (input.empty())
    return {};
  std::string out(4 * ((input.size() + 2) / 3), '\0');
  const int n =
      EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                      reinterpret_cast<const unsigned char *>(input.data()),
                      static_cast<int>(input.size()));
  require(n >= 0, "base64 encoding failed");
  out.resize(static_cast<std::size_t>(n));
  return out;
}
std::string base64_decode(const std::string &input) {
  if (input.empty())
    return {};
  std::string padded = input;
  while (padded.size() % 4)
    padded.push_back('=');
  std::string out((padded.size() / 4) * 3, '\0');
  const int n =
      EVP_DecodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                      reinterpret_cast<const unsigned char *>(padded.data()),
                      static_cast<int>(padded.size()));
  require(n >= 0, "invalid base64 data");
  std::size_t actual = static_cast<std::size_t>(n);
  if (!padded.empty() && padded.back() == '=')
    --actual;
  if (padded.size() > 1 && padded[padded.size() - 2] == '=')
    --actual;
  out.resize(actual);
  return out;
}
Sealed aes_gcm_encrypt(const std::string &key, const std::string &plaintext) {
  require(key.size() == 32, "AES-256 key must be 32 bytes");
  Sealed s;
  s.nonce = random_bytes(12);
  s.ciphertext.resize(plaintext.size());
  s.tag.resize(16);
  EVP_CIPHER_CTX *raw = EVP_CIPHER_CTX_new();
  require(raw != nullptr, "AES context allocation failed");
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
      raw, EVP_CIPHER_CTX_free);
  int n = 0, total = 0;
  require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                             nullptr) == 1,
          "AES-GCM init failed");
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                              static_cast<int>(s.nonce.size()), nullptr) == 1,
          "AES-GCM nonce setup failed");
  require(EVP_EncryptInit_ex(
              ctx.get(), nullptr, nullptr,
              reinterpret_cast<const unsigned char *>(key.data()),
              reinterpret_cast<const unsigned char *>(s.nonce.data())) == 1,
          "AES-GCM key setup failed");
  require(EVP_EncryptUpdate(
              ctx.get(), reinterpret_cast<unsigned char *>(s.ciphertext.data()),
              &n, reinterpret_cast<const unsigned char *>(plaintext.data()),
              static_cast<int>(plaintext.size())) == 1,
          "AES-GCM encrypt failed");
  total = n;
  require(EVP_EncryptFinal_ex(
              ctx.get(),
              reinterpret_cast<unsigned char *>(s.ciphertext.data()) + total,
              &n) == 1,
          "AES-GCM final failed");
  total += n;
  s.ciphertext.resize(total);
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                              static_cast<int>(s.tag.size()),
                              s.tag.data()) == 1,
          "AES-GCM tag read failed");
  return s;
}
std::string aes_gcm_decrypt(const std::string &key, const Sealed &s) {
  require(key.size() == 32 && s.nonce.size() == 12 && s.tag.size() == 16,
          "invalid AES-GCM parameters");
  std::string plain(s.ciphertext.size(), '\0');
  EVP_CIPHER_CTX *raw = EVP_CIPHER_CTX_new();
  require(raw != nullptr, "AES context allocation failed");
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
      raw, EVP_CIPHER_CTX_free);
  int n = 0, total = 0;
  require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                             nullptr) == 1,
          "AES-GCM init failed");
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                              static_cast<int>(s.nonce.size()), nullptr) == 1,
          "AES-GCM nonce setup failed");
  require(EVP_DecryptInit_ex(
              ctx.get(), nullptr, nullptr,
              reinterpret_cast<const unsigned char *>(key.data()),
              reinterpret_cast<const unsigned char *>(s.nonce.data())) == 1,
          "AES-GCM key setup failed");
  require(EVP_DecryptUpdate(
              ctx.get(), reinterpret_cast<unsigned char *>(plain.data()), &n,
              reinterpret_cast<const unsigned char *>(s.ciphertext.data()),
              static_cast<int>(s.ciphertext.size())) == 1,
          "AES-GCM decrypt failed");
  total = n;
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                              static_cast<int>(s.tag.size()),
                              const_cast<char *>(s.tag.data())) == 1,
          "AES-GCM tag setup failed");
  const int ok = EVP_DecryptFinal_ex(
      ctx.get(), reinterpret_cast<unsigned char *>(plain.data()) + total, &n);
  require(ok == 1, "authentication failed: wrong key or modified ciphertext");
  total += n;
  plain.resize(total);
  return plain;
}
nlohmann::json sealed_to_json(const Sealed &s) {
  return {{"nonce", base64_encode(s.nonce)},
          {"ciphertext", base64_encode(s.ciphertext)},
          {"tag", base64_encode(s.tag)}};
}
Sealed sealed_from_json(const nlohmann::json &v) {
  return {base64_decode(v.at("nonce").get<std::string>()),
          base64_decode(v.at("ciphertext").get<std::string>()),
          base64_decode(v.at("tag").get<std::string>())};
}
std::string password_hash(const std::string &password,
                          const std::string &salt) {
  std::string out(32, '\0');
  require(
      PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                        reinterpret_cast<const unsigned char *>(salt.data()),
                        static_cast<int>(salt.size()), kPbkdfRounds,
                        EVP_sha256(), static_cast<int>(out.size()),
                        reinterpret_cast<unsigned char *>(out.data())) == 1,
      "password hashing failed");
  return out;
}
bool password_matches(const std::string &password, const std::string &salt,
                      const std::string &expected) {
  const auto got = password_hash(password, salt);
  return got.size() == expected.size() &&
         CRYPTO_memcmp(got.data(), expected.data(), got.size()) == 0;
}
std::string issue_token(const std::string &username,
                        const std::string &secret) {
  const auto header = nlohmann::json{{"alg", "HS256"}, {"typ", "JWT"}}.dump();
  const auto payload =
      nlohmann::json{
          {"sub", username},
          {"exp", static_cast<long long>(std::time(nullptr) + 12 * 60 * 60)}}
          .dump();
  auto enc = [](const std::string &s) {
    auto x = base64_encode(s);
    for (char &c : x) {
      if (c == '+')
        c = '-';
      else if (c == '/')
        c = '_';
    }
    while (!x.empty() && x.back() == '=')
      x.pop_back();
    return x;
  };
  const auto input = enc(header) + "." + enc(payload);
  const auto sig = hmac_sha256(secret, input);
  return input + "." + enc(sig);
}
bool verify_token(const std::string &token, const std::string &secret,
                  std::string &username) {
  try {
    const auto a = token.find('.'),
               b = token.find('.', a == std::string::npos ? a : a + 1);
    if (a == std::string::npos || b == std::string::npos)
      return false;
    const auto input = token.substr(0, b), sig = token.substr(b + 1);
    auto dec = [](std::string s) {
      for (char &c : s) {
        if (c == '-')
          c = '+';
        else if (c == '_')
          c = '/';
      }
      return base64_decode(s);
    };
    const auto expected = hmac_sha256(secret, input), actual = dec(sig);
    if (expected.size() != actual.size() ||
        CRYPTO_memcmp(expected.data(), actual.data(), expected.size()) != 0)
      return false;
    const auto payload =
        nlohmann::json::parse(dec(token.substr(a + 1, b - a - 1)));
    if (payload.at("exp").get<long long>() <= std::time(nullptr))
      return false;
    username = payload.at("sub").get<std::string>();
    return !username.empty();
  } catch (...) {
    return false;
  }
}
void generate_ecdh_keypair(const std::string &private_path,
                           const std::string &public_path,
                           const std::string &password) {
  auto key = make_ec_key();
  BioPtr priv(BIO_new_file(private_path.c_str(), "wb"), BIO_free);
  require(priv && PEM_write_bio_PrivateKey(
                      priv.get(), key.get(), EVP_aes_256_cbc(),
                      reinterpret_cast<const unsigned char *>(password.data()),
                      static_cast<int>(password.size()), nullptr, nullptr) == 1,
          "cannot write private key");
  const int n = i2d_PUBKEY(key.get(), nullptr);
  require(n > 0, "cannot encode public key");
  std::string der(n, '\0');
  unsigned char *p = reinterpret_cast<unsigned char *>(der.data());
  require(i2d_PUBKEY(key.get(), &p) == n, "cannot encode public key");
  std::ofstream out(public_path, std::ios::binary);
  require(out.good(), "cannot write public key");
  out.write(der.data(), static_cast<std::streamsize>(der.size()));
  require(out.good(), "cannot write public key");
}
nlohmann::json wrap_note_key(const std::string &note_key,
                             const std::string &recipient_public_der,
                             const std::string &share_id) {
  const unsigned char *p =
      reinterpret_cast<const unsigned char *>(recipient_public_der.data());
  PkeyPtr recipient(
      d2i_PUBKEY(nullptr, &p, static_cast<long>(recipient_public_der.size())),
      EVP_PKEY_free);
  require(recipient != nullptr, "invalid recipient public key");
  auto ephemeral = make_ec_key();
  auto shared = derive_shared(ephemeral.get(), recipient.get());
  auto wrap = derive_wrap_key(shared, share_id);
  auto sealed = aes_gcm_encrypt(wrap, note_key);
  OPENSSL_cleanse(shared.data(), shared.size());
  OPENSSL_cleanse(wrap.data(), wrap.size());
  const int n = i2d_PUBKEY(ephemeral.get(), nullptr);
  require(n > 0, "cannot encode ephemeral key");
  std::string der(n, '\0');
  unsigned char *q = reinterpret_cast<unsigned char *>(der.data());
  require(i2d_PUBKEY(ephemeral.get(), &q) == n, "cannot encode ephemeral key");
  return {{"ephemeral_public_key", base64_encode(der)},
          {"nonce", base64_encode(sealed.nonce)},
          {"ciphertext", base64_encode(sealed.ciphertext)},
          {"tag", base64_encode(sealed.tag)}};
}
std::string unwrap_note_key(const nlohmann::json &bundle,
                            const std::string &private_pem,
                            const std::string &private_password,
                            const std::string &share_id) {
  BioPtr privbio(
      BIO_new_mem_buf(private_pem.data(), static_cast<int>(private_pem.size())),
      BIO_free);
  PkeyPtr priv(
      PEM_read_bio_PrivateKey(privbio.get(), nullptr, nullptr,
                              const_cast<char *>(private_password.c_str())),
      EVP_PKEY_free);
  require(priv != nullptr, "invalid recipient private key");
  auto der =
      base64_decode(bundle.at("ephemeral_public_key").get<std::string>());
  const unsigned char *p = reinterpret_cast<const unsigned char *>(der.data());
  PkeyPtr peer(d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size())),
               EVP_PKEY_free);
  require(peer != nullptr, "invalid ephemeral public key");
  auto shared = derive_shared(priv.get(), peer.get());
  auto wrap = derive_wrap_key(shared, share_id);
  OPENSSL_cleanse(shared.data(), shared.size());
  Sealed sealed{base64_decode(bundle.at("nonce").get<std::string>()),
                base64_decode(bundle.at("ciphertext").get<std::string>()),
                base64_decode(bundle.at("tag").get<std::string>())};
  auto note_key = aes_gcm_decrypt(wrap, sealed);
  OPENSSL_cleanse(wrap.data(), wrap.size());
  return note_key;
}
std::string sha256_fingerprint(const std::string &public_key_der) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  unsigned int n = 0;
  require(EVP_Digest(public_key_der.data(), public_key_der.size(), digest, &n,
                     EVP_sha256(), nullptr) == 1,
          "public-key fingerprint failed");
  static constexpr char hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (unsigned int i = 0; i < n; ++i) {
    out.push_back(hex[digest[i] >> 4]);
    out.push_back(hex[digest[i] & 0x0f]);
  }
  return out;
}
} // namespace crypto
