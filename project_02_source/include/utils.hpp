#pragma once
#include <iostream>
#include <vector>
#include <string>

//Đọc mật khẩu không hiện ra màn hình
std::string prompt_password(const std::string &prompt);
//Đọc/ghi file
std::string read_file(const std::string &path);
void write_file(const std::string &path, const std::string &bytes);
//Lưu trữ và tải khóa bí mật (base64)
void save_secret(const std::string &path, const std::string &secret);
std::string load_secret(const std::string &path);
//Kiểm tra xem có đủ tham số dòng lệnh hay không
std::string need(const std::vector<std::string> &a, std::size_t i, const char *what, const std::string &default_value = "");