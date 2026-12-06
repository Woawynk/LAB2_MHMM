#pragma once
#include <httplib.h>
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;
//Gửi JSON và trang thái HTTP cho client
void send_json(httplib::Response &res, int status, const json &value);
void send_error(httplib::Response &res, int status, const std::string &message);

//Phân tích nội dung JSON từ yêu cầu HTTP
bool parse_body(const httplib::Request &req, json &out);

//Kiểm tra xem JSON có phải là một đối tượng AES-GCM hợp lệ hay không
bool valid_sealed(const json &value, std::size_t exact_ciphertext = 0);
bool valid_wrapped_key(const json &value);

//Xác thực người dùng dựa trên Authorization của yêu cầu HTTP
bool auth_user(const httplib::Request &req, const std::string &secret, std::string &username);

//Tạo header Authorization với token
httplib::Headers auth_headers(const std::string &token);
//Gửi yêu cầu HTTP và nhận phản hồi JSON
json request_json(const std::string &base, const std::string &method, const std::string &path, const std::string &token, const json &body = json::object());
