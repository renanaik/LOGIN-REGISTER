#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonRandom.h>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

using namespace std;

const int PORT = 8080;
const string DATA_FILE = "users.txt";
const int SALT_BYTES = 16;
const int HASH_BYTES = 32;
const unsigned int PBKDF2_ITERATIONS = 10000;

string trim(const string &value) {
    size_t start = value.find_first_not_of(" \t\r\n");
    return (start == string::npos) ? "" : value.substr(start, value.find_last_not_of(" \t\r\n") - start + 1);
}

string toHex(const unsigned char *data, size_t len) {
    const char hexDigits[] = "0123456789abcdef";
    string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(hexDigits[(data[i] >> 4) & 0xF]);
        out.push_back(hexDigits[data[i] & 0xF]);
    }
    return out;
}

bool fromHex(const string &hexStr, vector<unsigned char> &out) {
    if (hexStr.size() % 2 != 0) return false;
    out.clear();
    for (size_t i = 0; i < hexStr.size(); i += 2) {
        if (!isxdigit(static_cast<unsigned char>(hexStr[i])) ||
            !isxdigit(static_cast<unsigned char>(hexStr[i + 1]))) return false;
        out.push_back(static_cast<unsigned char>(stoi(hexStr.substr(i, 2), nullptr, 16)));
    }
    return true;
}

bool derivePbkdf2(const string &password, const unsigned char *salt, size_t saltLen, unsigned char *outKey, size_t keyLen) {
    return CCKeyDerivationPBKDF(kCCPBKDF2, password.data(), password.size(), salt, saltLen,
                                kCCPRFHmacAlgSHA256, PBKDF2_ITERATIONS, outKey, keyLen) == kCCSuccess;
}

// Generate a random 16-byte salt and hash password with PBKDF2-HMAC-SHA256
bool hashPassword(const string &password, string &hashedRecord) {
    unsigned char salt[SALT_BYTES], key[HASH_BYTES];
    if (CCRandomGenerateBytes(salt, SALT_BYTES) != kCCSuccess) return false;
    if (!derivePbkdf2(password, salt, SALT_BYTES, key, HASH_BYTES)) return false;
    hashedRecord = "pbkdf2$" + toHex(salt, SALT_BYTES) + "$" + toHex(key, HASH_BYTES);
    return true;
}

// Verify password against pbkdf2$salt$hash (with plain-text fallback for legacy lines)
bool verifyPassword(const string &password, const string &storedSecret) {
    const string prefix = "pbkdf2$";
    if (storedSecret.rfind(prefix, 0) != 0) return storedSecret == password;

    size_t sep = storedSecret.find('$', prefix.size());
    if (sep == string::npos) return false;

    vector<unsigned char> salt, expected;
    if (!fromHex(storedSecret.substr(prefix.size(), sep - prefix.size()), salt) ||
        !fromHex(storedSecret.substr(sep + 1), expected) || expected.empty()) return false;

    vector<unsigned char> actual(expected.size());
    if (!derivePbkdf2(password, salt.data(), salt.size(), actual.data(), actual.size())) return false;

    unsigned char diff = 0;
    for (size_t i = 0; i < expected.size(); i++) diff |= expected[i] ^ actual[i];
    return diff == 0;
}

bool validateRegistration(const string &username, const string &password, string &errorMessage) {
    if (username.size() < 3 || username.size() > 20) {
        errorMessage = "Username must be 3 to 20 characters and use only letters, numbers, or underscores.";
        return false;
    }
    for (char ch : username) {
        if (!isalnum(static_cast<unsigned char>(ch)) && ch != '_') {
            errorMessage = "Username must be 3 to 20 characters and use only letters, numbers, or underscores.";
            return false;
        }
    }
    if (password.size() < 4 || password.size() > 64) {
        errorMessage = "Password must be between 4 and 64 characters long.";
        return false;
    }
    if (trim(password).empty()) {
        errorMessage = "Password cannot contain only spaces.";
        return false;
    }
    for (char ch : password) {
        if (iscntrl(static_cast<unsigned char>(ch))) {
            errorMessage = "Password contains invalid control characters.";
            return false;
        }
    }
    return true;
}

// Look up a user in users.txt (format: "<username> <storedSecret>")
bool findUserSecret(const string &username, string &storedSecret, bool &fileExists) {
    ifstream input(DATA_FILE);
    fileExists = input.is_open();
    if (!fileExists) return false;

    string line;
    while (getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t spacePos = line.find(' ');
        if (spacePos != string::npos && line.substr(0, spacePos) == username) {
            storedSecret = line.substr(spacePos + 1);
            return !storedSecret.empty();
        }
    }
    return false;
}

bool registerUser(const string &username, const string &password, string &errorMessage) {
    if (username.empty() || password.empty()) {
        errorMessage = "Username and password cannot be empty.";
        return false;
    }
    if (!validateRegistration(username, password, errorMessage)) return false;

    string existingSecret, hashedRecord;
    bool fileExists = false;
    if (findUserSecret(username, existingSecret, fileExists)) {
        errorMessage = "Username already exists. Please choose another one.";
        return false;
    }
    if (!hashPassword(password, hashedRecord)) {
        errorMessage = "Failed to hash password securely.";
        return false;
    }

    ofstream output(DATA_FILE, ios::app);
    if (!output.is_open()) {
        errorMessage = "Could not open the user data file.";
        return false;
    }
    output << username << " " << hashedRecord << "\n";
    return true;
}

bool loginUser(const string &username, const string &password, string &errorMessage) {
    if (username.empty() || password.empty()) {
        errorMessage = "Username and password cannot be empty.";
        return false;
    }
    string storedSecret;
    bool fileExists = false;
    if (!findUserSecret(username, storedSecret, fileExists)) {
        errorMessage = fileExists ? "Invalid username or password." : "No user data file found yet.";
        return false;
    }
    if (!verifyPassword(password, storedSecret)) {
        errorMessage = "Invalid username or password.";
        return false;
    }
    return true;
}

// Extract a JSON string value by key, handling escaped characters (quotes, backslashes, etc.)
string extractJsonValue(const string &body, const string &key) {
    size_t keyPos = body.find("\"" + key + "\"");
    if (keyPos == string::npos) return "";
    size_t pos = body.find(':', keyPos + key.size() + 2);
    if (pos == string::npos) return "";

    while (++pos < body.size() && isspace(static_cast<unsigned char>(body[pos]))) {}
    if (pos >= body.size() || body[pos] != '"') return "";

    string result;
    while (++pos < body.size()) {
        char ch = body[pos];
        if (ch == '\\' && pos + 1 < body.size()) {
            char next = body[++pos];
            result.push_back(next == 'n' ? '\n' : next == 'r' ? '\r' : next == 't' ? '\t' : next);
        } else if (ch == '"') {
            return result;
        } else {
            result.push_back(ch);
        }
    }
    return "";
}

string httpJsonResponse(int statusCode, bool success, const string &message) {
    const char *statusText = statusCode == 400 ? "Bad Request"
                           : statusCode == 401 ? "Unauthorized"
                           : statusCode == 404 ? "Not Found"
                           : statusCode == 405 ? "Method Not Allowed" : "OK";

    string escaped;
    for (char ch : message) {
        if (ch == '"' || ch == '\\') escaped.push_back('\\');
        escaped.push_back(ch);
    }

    string body = string("{\"success\":") + (success ? "true" : "false") + ",\"message\":\"" + escaped + "\"}";
    ostringstream res;
    res << "HTTP/1.1 " << statusCode << " " << statusText << "\r\n"
        << "Content-Type: application/json\r\nContent-Length: " << body.size() << "\r\n"
        << "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Access-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n" << body;
    return res.str();
}

string handleRequest(const string &rawRequest) {
    size_t headerEnd = rawRequest.find("\r\n\r\n");
    string headers = rawRequest.substr(0, headerEnd == string::npos ? rawRequest.size() : headerEnd);
    string body = (headerEnd == string::npos) ? "" : rawRequest.substr(headerEnd + 4);

    string method, path;
    istringstream(headers) >> method >> path;
    cout << "Received request: " << method << " " << path << endl;

    if (method == "OPTIONS") return httpJsonResponse(200, true, "Preflight OK");
    if (method == "GET") return httpJsonResponse(200, true, "Backend is running.");
    if (method != "POST") return httpJsonResponse(405, false, "Unsupported request method.");

    string username = trim(extractJsonValue(body, "username"));
    string password = extractJsonValue(body, "password");
    string err;

    if (path == "/register") {
        return registerUser(username, password, err)
             ? httpJsonResponse(200, true, "Registration successful. You can now log in.")
             : httpJsonResponse(400, false, err);
    }
    if (path == "/login") {
        return loginUser(username, password, err)
             ? httpJsonResponse(200, true, "Login successful. Welcome back!")
             : httpJsonResponse(401, false, err);
    }
    return httpJsonResponse(404, false, "Endpoint not found.");
}

int getContentLength(const string &headers) {
    istringstream stream(headers);
    string line;
    while (getline(stream, line)) {
        size_t colon = line.find(':');
        if (colon != string::npos) {
            string key = trim(line.substr(0, colon));
            if (key.size() == 14 && strncasecmp(key.c_str(), "Content-Length", 14) == 0) {
                try { return stoi(trim(line.substr(colon + 1))); } catch (...) { return 0; }
            }
        }
    }
    return 0;
}

int main() {
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        cerr << "Failed to create socket: " << strerror(errno) << endl;
        return 1;
    }

    int reuse = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (::bind(serverSocket, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0 || listen(serverSocket, 10) < 0) {
        cerr << "Failed to start server on port " << PORT << ": " << strerror(errno) << endl;
        close(serverSocket);
        return 1;
    }

    cout << "C++ backend listening at http://127.0.0.1:" << PORT << endl;
    cout << "Open the frontend in your browser and submit the forms." << endl;

    while (true) {
        int clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket < 0) continue;

        string req;
        char buf[4096];
        while (true) {
            ssize_t n = recv(clientSocket, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, n);
            size_t headerEnd = req.find("\r\n\r\n");
            if (headerEnd != string::npos) {
                int len = getContentLength(req.substr(0, headerEnd));
                if (len <= 0 || req.size() - (headerEnd + 4) >= static_cast<size_t>(len)) break;
            }
        }

        string response = handleRequest(req);
        send(clientSocket, response.c_str(), response.size(), 0);
        close(clientSocket);
    }
}
