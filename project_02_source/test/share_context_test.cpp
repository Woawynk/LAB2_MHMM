#include "crypto.hpp"
#include "store.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
std::string read_file(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    throw std::runtime_error("cannot open test file: " + path.string());
  }
  return std::string(std::istreambuf_iterator<char>(input), {});
}

std::string unique_suffix() {
  static constexpr char hex[] = "0123456789abcdef";
  const auto bytes = crypto::random_bytes(16);
  std::string suffix;
  suffix.reserve(bytes.size() * 2);
  for (const unsigned char byte : bytes) {
    suffix.push_back(hex[byte >> 4]);
    suffix.push_back(hex[byte & 0x0f]);
  }
  return suffix;
}

class TemporaryDirectory {
public:
  explicit TemporaryDirectory(std::filesystem::path path)
      : path_(std::move(path)) {
    std::filesystem::create_directory(path_);
  }

  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove(path_ / "test.sqlite-wal", error);
    std::filesystem::remove(path_ / "test.sqlite-shm", error);
    std::filesystem::remove(path_ / "test.sqlite", error);
    std::filesystem::remove(path_ / "recipient-private.pem", error);
    std::filesystem::remove(path_ / "recipient-public.der", error);
    std::filesystem::remove(path_, error);
  }

  const std::filesystem::path &path() const { return path_; }

private:
  std::filesystem::path path_;
};
} // namespace

int main() {
  try {
    TemporaryDirectory temp(std::filesystem::temp_directory_path() /
                            ("lab2-share-context-" + unique_suffix()));
    const auto database_path = temp.path() / "test.sqlite";
    const auto private_key_path = temp.path() / "recipient-private.pem";
    const auto public_key_path = temp.path() / "recipient-public.der";
    constexpr char private_key_password[] = "recipient-test-password";
    const auto note_key = crypto::random_bytes(32);

    {
      Store store(database_path.string());
      if (!store.register_user("test-owner", "test-owner-password")) {
        throw std::runtime_error("test account registration failed");
      }

      const auto ciphertext = crypto::sealed_to_json(
          crypto::aes_gcm_encrypt(note_key, "shared test file"));
      const auto note_id = store.add_note("test-owner", ciphertext.dump());
      crypto::generate_ecdh_keypair(private_key_path.string(),
                                    public_key_path.string(),
                                    private_key_password);

      const auto wrapped_key =
          crypto::wrap_note_key(note_key, read_file(public_key_path), note_id);
      const auto share_id =
          store.create_share("test-owner", note_id, 5, wrapped_key.dump());
      if (!share_id) {
        throw std::runtime_error("test share creation failed");
      }

      const auto [status, share] = store.get_share(*share_id);
      if (status != 1 || share.at("note_id").get<std::string>() != note_id) {
        throw std::runtime_error("share response did not contain its note ID");
      }

      const auto note_key_from_share = crypto::unwrap_note_key(
          share.at("wrapped_key"), read_file(private_key_path),
          private_key_password, share.at("note_id").get<std::string>());
      if (note_key_from_share != note_key) {
        throw std::runtime_error("recipient recovered the wrong note key");
      }
      const auto plaintext = crypto::aes_gcm_decrypt(
          note_key_from_share,
          crypto::sealed_from_json(share.at("ciphertext")));
      if (plaintext != "shared test file") {
        throw std::runtime_error("recipient did not recover the shared file");
      }

      bool rejected_share_id = false;
      try {
        crypto::unwrap_note_key(share.at("wrapped_key"),
                                read_file(private_key_path),
                                private_key_password, *share_id);
      } catch (const std::exception &) {
        rejected_share_id = true;
      }
      if (!rejected_share_id) {
        throw std::runtime_error(
            "wrapped key unexpectedly accepted the share ID as context");
      }
    }

    std::cout << "ECDH share context test passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "ECDH share context test failed: " << error.what() << '\n';
    return 1;
  }
}
