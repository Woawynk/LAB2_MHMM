#include "app.hpp"
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
int main(int argc, char **argv) {
  try {
    if (argc >= 2 && std::string(argv[1]) == "server") {
      const std::string bind = argc > 2 ? argv[2] : "127.0.0.1";
      const int port = argc > 3 ? std::stoi(argv[3]) : 8080;
      const std::string db = argc > 4 ? argv[4] : "lab2.sqlite";
      const std::string cert = argc > 5 ? argv[5] : "",
                        key = argc > 6 ? argv[6] : "";
      const char *env = std::getenv("LAB2_JWT_SECRET");
      const std::string secret = env ? env : "";
      if ((cert.empty()) != key.empty())
        throw std::runtime_error(
            "provide both TLS certificate and private key, or neither");
      return run_server(bind, port, db, secret, cert, key);
    }
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i)
      args.emplace_back(argv[i]);
    return run_cli(args);
  } catch (const std::exception &e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}
