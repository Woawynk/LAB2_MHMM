#include "utils.hpp"
#include "crypto.hpp"

#include <fstream>

#ifdef _WIN32
#include <Windows.h>
#include <conio.h>
#endif

std::string prompt_password(const std::string &prompt) {
  std::cout << prompt << std::flush;
#ifdef _WIN32
  std::string value;
  const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
  DWORD console_mode = 0;
  if (input == INVALID_HANDLE_VALUE || !GetConsoleMode(input, &console_mode)) {
    if (!std::getline(std::cin, value))
      throw std::runtime_error("cannot read password from standard input");
    std::cout << "\n";
    return value;
  }

  for (;;) {
    const int ch = _getch();
    if (ch == '\r' || ch == '\n')
      break;
    if ((ch == '\b' || ch == 127) && !value.empty())
      value.pop_back();
    else if (ch >= 32 && ch <= 126)
      value.push_back(static_cast<char>(ch));
  }
  std::cout << "\n";
  return value;
#else
  std::string value;
  std::getline(std::cin, value);
  return value;
#endif
}
std::string read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in)
    throw std::runtime_error("cannot open file: " + path);
  return std::string(std::istreambuf_iterator<char>(in), {});
}
void write_file(const std::string &path, const std::string &bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out)
    throw std::runtime_error("cannot create file: " + path);
  out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  if (!out)
    throw std::runtime_error("cannot write file: " + path);
}
void save_secret(const std::string &path, const std::string &secret) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out)
    throw std::runtime_error("cannot write key file");
  out << crypto::base64_encode(secret) << "\n";
  if (!out)
    throw std::runtime_error("cannot write key file");
}
std::string load_secret(const std::string &path) {
  auto s = read_file(path);
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r'))
    s.pop_back();
  return crypto::base64_decode(s);
}
std::string need(const std::vector<std::string> &a, std::size_t i,
                 const char *what) {
  if (a.size() <= i)
    throw std::runtime_error(std::string("missing ") + what);
  return a[i];
}