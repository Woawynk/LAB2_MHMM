#pragma once
#include <string>
int run_server(const std::string &bind, int port, const std::string &database, const std::string &secret, const std::string &cert, const std::string &private_key);
