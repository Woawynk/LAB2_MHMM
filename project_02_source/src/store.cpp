#include "store.hpp"
#include "crypto.hpp"
#include <ctime>
#include <stdexcept>

namespace {
void check(int rc, sqlite3 *db, const char *action) {
  if (rc != SQLITE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW)
    throw std::runtime_error(std::string(action) + ": " + sqlite3_errmsg(db));
}
class Statement {
public:
  Statement(sqlite3 *db, const char *sql) : db_(db) {
    check(sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr), db, "prepare SQL");
  }
  ~Statement() { sqlite3_finalize(stmt_); }
  sqlite3_stmt *get() { return stmt_; }

private:
  sqlite3 *db_;
  sqlite3_stmt *stmt_ = nullptr;
};
void bind_text(sqlite3 *db, sqlite3_stmt *stmt, int i, const std::string &s) {
  check(sqlite3_bind_text(stmt, i, s.data(), static_cast<int>(s.size()),
                          SQLITE_TRANSIENT),
        db, "bind SQL text");
}
std::string make_id() {
  auto id = crypto::base64_encode(crypto::random_bytes(24));
  for (char &c : id) {
    if (c == '+')
      c = '-';
    else if (c == '/')
      c = '_';
  }
  while (!id.empty() && id.back() == '=')
    id.pop_back();
  return id;
}
std::string col(sqlite3_stmt *stmt, int i) {
  const auto *p = sqlite3_column_text(stmt, i);
  const int n = sqlite3_column_bytes(stmt, i);
  return p ? std::string(reinterpret_cast<const char *>(p),
                         static_cast<std::size_t>(n))
           : std::string{};
}
} // namespace
Store::Store(const std::string &path) {
  if (sqlite3_open_v2(path.c_str(), &db_,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                          SQLITE_OPEN_FULLMUTEX,
                      nullptr) != SQLITE_OK)
    throw std::runtime_error("cannot open SQLite database");
  char *error = nullptr;
  const char *schema =
      "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;"
      "CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,salt BLOB "
      "NOT NULL,password_hash BLOB NOT NULL);"
      "CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY,owner TEXT NOT "
      "NULL,ciphertext TEXT NOT NULL,created_at INTEGER NOT NULL,FOREIGN "
      "KEY(owner) REFERENCES users(username) ON DELETE CASCADE);"
      "CREATE TABLE IF NOT EXISTS shares(id TEXT PRIMARY KEY,note_id TEXT NOT "
      "NULL,wrapped_key TEXT NOT NULL,expires_at INTEGER NOT NULL,FOREIGN "
      "KEY(note_id) REFERENCES notes(id) ON DELETE CASCADE);"
      "CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner); CREATE "
      "INDEX IF NOT EXISTS idx_shares_expiry ON shares(expires_at);";
  if (sqlite3_exec(db_, schema, nullptr, nullptr, &error) != SQLITE_OK) {
    std::string message = error ? error : "schema error";
    sqlite3_free(error);
    sqlite3_close(db_);
    db_ = nullptr;
    throw std::runtime_error(message);
  }
}
Store::~Store() {
  if (db_)
    sqlite3_close(db_);
}
bool Store::register_user(const std::string &username,
                          const std::string &password) {
  if (username.size() < 3 || username.size() > 80 || password.size() < 10 ||
      password.size() > 1024)
    return false;
  std::lock_guard lock(mutex_);
  const auto salt = crypto::random_bytes(16);
  const auto hash = crypto::password_hash(password, salt);
  Statement s(db_,
              "INSERT INTO users(username,salt,password_hash) VALUES(?,?,?)");
  bind_text(db_, s.get(), 1, username);
  sqlite3_bind_blob(s.get(), 2, salt.data(), static_cast<int>(salt.size()),
                    SQLITE_TRANSIENT);
  sqlite3_bind_blob(s.get(), 3, hash.data(), static_cast<int>(hash.size()),
                    SQLITE_TRANSIENT);
  const int rc = sqlite3_step(s.get());
  if (rc == SQLITE_CONSTRAINT)
    return false;
  check(rc, db_, "register account");
  return true;
}
bool Store::authenticate(const std::string &username,
                         const std::string &password) {
  std::lock_guard lock(mutex_);
  Statement s(db_, "SELECT salt,password_hash FROM users WHERE username=?");
  bind_text(db_, s.get(), 1, username);
  const int rc = sqlite3_step(s.get());
  if (rc == SQLITE_DONE)
    return false;
  check(rc, db_, "find account");
  const auto *salt = sqlite3_column_blob(s.get(), 0);
  const int salt_n = sqlite3_column_bytes(s.get(), 0);
  const auto *hash = sqlite3_column_blob(s.get(), 1);
  const int hash_n = sqlite3_column_bytes(s.get(), 1);
  return crypto::password_matches(
      password,
      std::string(static_cast<const char *>(salt),
                  static_cast<std::size_t>(salt_n)),
      std::string(static_cast<const char *>(hash),
                  static_cast<std::size_t>(hash_n)));
}
std::string Store::add_note(const std::string &owner,
                            const std::string &ciphertext_json) {
  const auto id = make_id();
  std::lock_guard lock(mutex_);
  Statement s(
      db_, "INSERT INTO notes(id,owner,ciphertext,created_at) VALUES(?,?,?,?)");
  bind_text(db_, s.get(), 1, id);
  bind_text(db_, s.get(), 2, owner);
  bind_text(db_, s.get(), 3, ciphertext_json);
  sqlite3_bind_int64(s.get(), 4,
                     static_cast<sqlite3_int64>(std::time(nullptr)));
  check(sqlite3_step(s.get()), db_, "save note");
  return id;
}
nlohmann::json Store::list_notes(const std::string &owner) {
  std::lock_guard lock(mutex_);
  Statement s(
      db_,
      "SELECT id,created_at FROM notes WHERE owner=? ORDER BY created_at DESC");
  bind_text(db_, s.get(), 1, owner);
  nlohmann::json out = nlohmann::json::array();
  int rc;
  while ((rc = sqlite3_step(s.get())) == SQLITE_ROW)
    out.push_back({{"id", col(s.get(), 0)},
                   {"created_at", sqlite3_column_int64(s.get(), 1)}});
  check(rc, db_, "list notes");
  return out;
}
std::optional<std::string> Store::get_note(const std::string &owner,
                                           const std::string &note_id) {
  std::lock_guard lock(mutex_);
  Statement s(db_, "SELECT ciphertext FROM notes WHERE owner=? AND id=?");
  bind_text(db_, s.get(), 1, owner);
  bind_text(db_, s.get(), 2, note_id);
  const int rc = sqlite3_step(s.get());
  if (rc == SQLITE_DONE)
    return std::nullopt;
  check(rc, db_, "get note");
  return col(s.get(), 0);
}
bool Store::delete_note(const std::string &owner, const std::string &note_id) {
  std::lock_guard lock(mutex_);
  Statement s(db_, "DELETE FROM notes WHERE owner=? AND id=?");
  bind_text(db_, s.get(), 1, owner);
  bind_text(db_, s.get(), 2, note_id);
  check(sqlite3_step(s.get()), db_, "delete note");
  return sqlite3_changes(db_) > 0;
}
std::optional<std::string>
Store::create_share(const std::string &owner, const std::string &note_id,
                    int minutes, const std::string &wrapped_key_json) {
  if (minutes < 1 || minutes > 10080)
    return std::nullopt;
  std::lock_guard lock(mutex_);
  Statement own(db_, "SELECT 1 FROM notes WHERE owner=? AND id=?");
  bind_text(db_, own.get(), 1, owner);
  bind_text(db_, own.get(), 2, note_id);
  if (sqlite3_step(own.get()) != SQLITE_ROW)
    return std::nullopt;
  const auto id = make_id();
  Statement s(
      db_,
      "INSERT INTO shares(id,note_id,wrapped_key,expires_at) VALUES(?,?,?,?)");
  bind_text(db_, s.get(), 1, id);
  bind_text(db_, s.get(), 2, note_id);
  bind_text(db_, s.get(), 3, wrapped_key_json);
  sqlite3_bind_int64(
      s.get(), 4,
      static_cast<sqlite3_int64>(std::time(nullptr) + minutes * 60));
  check(sqlite3_step(s.get()), db_, "create share");
  return id;
}
std::pair<int, nlohmann::json> Store::get_share(const std::string &share_id) {
  std::lock_guard lock(mutex_);
  Statement s(db_, "SELECT n.id,n.ciphertext,s.wrapped_key,s.expires_at FROM "
                   "shares s JOIN notes n ON n.id=s.note_id WHERE s.id=?");
  bind_text(db_, s.get(), 1, share_id);
  const int rc = sqlite3_step(s.get());
  if (rc == SQLITE_DONE)
    return {0, {}};
  check(rc, db_, "get share");
  const auto expiry = sqlite3_column_int64(s.get(), 3);
  if (expiry <= std::time(nullptr)) {
    Statement d(db_, "DELETE FROM shares WHERE id=?");
    bind_text(db_, d.get(), 1, share_id);
    check(sqlite3_step(d.get()), db_, "remove expired share");
    return {2, {}};
  }
  return {1,
          {{"note_id", col(s.get(), 0)},
           {"ciphertext", nlohmann::json::parse(col(s.get(), 1))},
           {"wrapped_key", nlohmann::json::parse(col(s.get(), 2))},
           {"expires_at", expiry}}};
}
bool Store::revoke_share(const std::string &owner,
                         const std::string &share_id) {
  std::lock_guard lock(mutex_);
  Statement s(db_, "DELETE FROM shares WHERE id=? AND note_id IN (SELECT id "
                   "FROM notes WHERE owner=?)");
  bind_text(db_, s.get(), 1, share_id);
  bind_text(db_, s.get(), 2, owner);
  check(sqlite3_step(s.get()), db_, "revoke share");
  return sqlite3_changes(db_) > 0;
}
