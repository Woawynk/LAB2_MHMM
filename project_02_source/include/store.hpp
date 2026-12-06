#pragma once
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <sqlite3.h>
#include <string>
#include <vector>

class Store {
public:
  explicit Store(const std::string &path);
  ~Store();
  Store(const Store &) = delete;
  Store &operator=(const Store &) = delete;
  bool register_user(const std::string &username, const std::string &password);
  bool authenticate(const std::string &username, const std::string &password);
  std::string add_note(const std::string &owner,
                       const std::string &ciphertext_json);
  nlohmann::json list_notes(const std::string &owner);
  std::optional<std::string> get_note(const std::string &owner,
                                      const std::string &note_id);
  bool delete_note(const std::string &owner, const std::string &note_id);
  std::optional<std::string> create_share(const std::string &owner,
                                          const std::string &note_id,
                                          int minutes,
                                          const std::string &wrapped_key_json);
  // Returns 0 when missing, 1 when live, and 2 when expired.
  std::pair<int, nlohmann::json> get_share(const std::string &share_id);
  bool revoke_share(const std::string &owner, const std::string &share_id);

private:
  sqlite3 *db_ = nullptr;
  std::mutex mutex_;
};
