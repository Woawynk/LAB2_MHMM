#include "utils.hpp"
#include "net_utils.hpp"
#include "crypto.hpp"

std::string username;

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
        need(a, 1, "base URL", "http://127.0.0.1:8080"), "POST", "/api/register", "",
        {{"username", need(a, 2, "username")}, {"password", pass}});
    std::cout << out.dump(2) << "\n";
    return 0;
  }
  if (cmd == "login") {
    const auto pass = prompt_password("Password: ");
    auto out = request_json(
        need(a, 1, "base URL", "http://127.0.0.1:8080"), "POST", "/api/login", "",
        {{"username", need(a, 2, "username")}, {"password", pass}});
    username = need(a, 2, "username");
    std::cout << out.at("token").get<std::string>() << "\n";
    write_file(username + ".token", out.at("token").get<std::string>());
    std::cerr << "Copy this token for authenticated commands. It expires in 12 hours.\n";
    return 0;
  }
  if (cmd == "keygen") {
    const auto pass = prompt_password("Private-key password (10+ characters): ");
    if (pass.size() < 10)
      throw std::runtime_error("private-key password must be at least 10 characters");
    const auto confirm = prompt_password("Confirm private-key password: ");
    if (pass != confirm)
      throw std::runtime_error("passwords do not match");
    const auto pubpath = need(a, 2, "public DER path", "public.der");
    crypto::generate_ecdh_keypair(need(a, 1, "private PEM path", "private.pem"), pubpath, pass);
    std::cout << "Encrypted key pair created. Verify this fingerprint with the recipient over a trusted channel:\n"
              << crypto::sha256_fingerprint(read_file(pubpath)) << "\n";
    return 0;
  }
  if (cmd == "upload") {
    const auto base = need(a, 1, "base URL", "http://127.0.0.1:8080"), token = need(a, 2, "token", read_file(username + ".token")),
               in = need(a, 3, "input file", "input.txt"),
               keypath = need(a, 4, "key output file", "note.key");
    const auto key = crypto::random_bytes(32);
    auto envelope = crypto::sealed_to_json(crypto::aes_gcm_encrypt(key, read_file(in)));
    auto result = request_json(base, "POST", "/api/notes", token,
                               {{"ciphertext", envelope}});
    save_secret(keypath, key);
    std::cout << "Note ID: " << result.at("id")
              << "\nKey saved locally to: " << keypath << "\n";
    write_file(".note_id", result.at("id").get<std::string>());
    return 0;
  }
  if (cmd == "list") {
    std::cout << request_json(need(a, 1, "base URL", "http://127.0.0.1:8080"), "GET", "/api/notes",
                              need(a, 2, "token", read_file(username + ".token"))).dump(2)
              << "\n";
    return 0;
  }
  if (cmd == "download") {
    const auto base = need(a, 1, "base URL", "http://127.0.0.1:8080"), token = need(a, 2, "token", read_file(username + ".token")),
               id = need(a, 3, "note ID", read_file(".note_id")), keypath = need(a, 4, "key file", "note.key"),
               outpath = need(a, 5, "output file", "output.txt");
    auto data = request_json(base, "GET", "/api/notes/" + id, token);
    auto key = load_secret(keypath);
    auto plain = crypto::aes_gcm_decrypt(
        key, crypto::sealed_from_json(data.at("ciphertext")));
    write_file(outpath, plain);
    std::cout << "Decrypted file written to " << outpath << "\n";
    return 0;
  }
  if (cmd == "share") {
    const auto base = need(a, 1, "base URL", "http://127.0.0.1:8080"), token = need(a, 2, "token", read_file(username + ".token")),
               id = need(a, 3, "note ID", read_file(".note_id")), keypath = need(a, 4, "note key file", "note.key"),
               pubpath = need(a, 5, "recipient public DER", "public.der");
    const int minutes = std::stoi(need(a, 6, "minutes", "10"));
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
    const auto base = need(a, 1, "base URL", "http://127.0.0.1:8080"), id = need(a, 2, "share ID"),
               private_path = need(a, 3, "recipient private PEM", "private.pem"),
               outpath = need(a, 4, "output file", "output.txt");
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
    request_json(need(a, 1, "base URL", "http://127.0.0.1:8080"), "DELETE",
                 "/api/share/" + need(a, 3, "share ID"), need(a, 2, "token", read_file(username + ".token")));
    std::cout << "Share revoked.\n";
    return 0;
  }
  if (cmd == "delete") {
    request_json(need(a, 1, "base URL", "http://127.0.0.1:8080"), "DELETE",
                 "/api/notes/" + need(a, 3, "note ID", read_file(".note_id")), need(a, 2, "token", read_file(username + ".token")));
    std::cout << "Note deleted.\n";
    return 0;
  }
  usage();
  return 2;
}
