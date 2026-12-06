#pragma once
#include <string>
#include <vector>
int run_server(const std::string &bind, int port, const std::string &database,
               const std::string &secret, const std::string &cert,
               const std::string &private_key);
int run_cli(const std::vector<std::string> &args);
