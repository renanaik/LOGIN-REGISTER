#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonRandom.h>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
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

struct HttpRequest {
    string method;
    string path;
    map<string, string> headers;
    string body;
};

string trim(const string &value) {
    size_t start = value.find_first_not_of(" \t\r\n");
    if (start == string::npos) {
        return "";
    }

    size_t end = value.find_last_not_of(" \t\r\n");
    return value.substr(start, end - start + 1);
}

string toLowerCopy(const string &value) {
    string result = value;
    for (char &ch : result) {
        ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    }
    return result;
}

string toHex(const unsigned char *data, size_t length) {
    ostringstream oss;
    oss << hex << setfill('0');
    for (size_t i = 0; i < length; i++) {
        oss << setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

bool fromHex(const string &hexStr, vector<unsigned char> &out) {
    if (hexStr.size() % 2 != 0) {
        return false;
    }
    out.clear();
    out.reserve(hexStr.size() / 2);

    for (size_t i = 0; i < hexStr.size(); i += 2) {
        unsigned int byteVal = 0;
        istringstream iss(hexStr.substr(i, 2));
        if (!(iss >> hex >> byteVal) || !isxdigit(static_cast<unsigned char>(hexStr[i])) ||
            !isxdigit(static_cast<unsigned char>(hexStr[i + 1]))) {
            return false;
        }
        out.push_back(static_cast<unsigned char>(byteVal));
    }
    return true;
}

// Hash a password using macOS CommonCrypto (random 16-byte salt + PBKDF2-HMAC-SHA256)
bool hashPassword(const string &password, string &hashedRecord) {
    unsigned char salt[SALT_BYTES];
    if (CCRandomGenerateBytes(salt, sizeof(salt)) != kCCSuccess) {
        return false;
    }

    unsigned char derivedKey[HASH_BYTES];
    int status = CCKeyDerivationPBKDF(
        kCCPBKDF2,
        password.data(),
        password.size(),
        salt,
        sizeof(salt),
        kCCPRFHmacAlgSHA256,
        PBKDF2_ITERATIONS,
        derivedKey,
        sizeof(derivedKey)
    );

    if (status != kCCSuccess) {
        return false;
    }

    hashedRecord = "pbkdf2$" + toHex(salt, sizeof(salt)) + "$" + toHex(derivedKey, sizeof(derivedKey));
    return true;
}

// Verify password against stored record (supports pbkdf2$salt$hash and legacy plain-text fallback)
bool verifyPassword(const string &password, const string &storedSecret) {
    const string prefix = "pbkdf2$";
    if (storedSecret.rfind(prefix, 0) == 0) {
        size_t secondDollar = storedSecret.find('$', prefix.size());
        if (secondDollar == string::npos) {
            return false;
        }

        string saltHex = storedSecret.substr(prefix.size(), secondDollar - prefix.size());
        string expectedHex = storedSecret.substr(secondDollar + 1);

        vector<unsigned char> salt;
        vector<unsigned char> expectedHash;
        if (!fromHex(saltHex, salt) || !fromHex(expectedHex, expectedHash) || expectedHash.empty()) {
            return false;
        }

        vector<unsigned char> computedHash(expectedHash.size());
        int status = CCKeyDerivationPBKDF(
            kCCPBKDF2,
            password.data(),
            password.size(),
            salt.data(),
            salt.size(),
            kCCPRFHmacAlgSHA256,
            PBKDF2_ITERATIONS,
            computedHash.data(),
            computedHash.size()
        );

        if (status != kCCSuccess) {
            return false;
        }

        unsigned char diff = 0;
        for (size_t i = 0; i < expectedHash.size(); i++) {
            diff |= static_cast<unsigned char>(expectedHash[i] ^ computedHash[i]);
        }
        return diff == 0;
    }

    return storedSecret == password;
}

bool isValidUsername(const string &username) {
    if (username.size() < 3 || username.size() > 20) {
        return false;
    }

    for (char ch : username) {
        if (!isalnum(static_cast<unsigned char>(ch)) && ch != '_') {
            return false;
        }
    }

    return true;
}

// Passwords must be 4-64 chars, cannot be only spaces, and cannot contain control characters
bool isValidPassword(const string &password, string &errorMessage) {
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

// Parse a single line from users.txt as "<username> <storedSecret>"
bool parseUserLine(const string &line, string &fileUser, string &fileSecret) {
    string cleanLine = line;
    if (!cleanLine.empty() && cleanLine.back() == '\r') {
        cleanLine.pop_back();
    }

    size_t spacePos = cleanLine.find(' ');
    if (spacePos == string::npos || spacePos == 0) {
        return false;
    }

    fileUser = cleanLine.substr(0, spacePos);
    fileSecret = cleanLine.substr(spacePos + 1);
    return !fileSecret.empty();
}

bool userExists(const string &username) {
    ifstream input(DATA_FILE);
    if (!input.is_open()) {
        return false;
    }

    string line;
    while (getline(input, line)) {
        string fileUser;
        string fileSecret;
        if (parseUserLine(line, fileUser, fileSecret) && fileUser == username) {
            return true;
        }
    }

    return false;
}

bool registerUser(const string &username, const string &password, string &errorMessage) {
    if (username.empty() || password.empty()) {
        errorMessage = "Username and password cannot be empty.";
        return false;
    }

    if (!isValidUsername(username)) {
        errorMessage = "Username must be 3 to 20 characters and use only letters, numbers, or underscores.";
        return false;
    }

    if (!isValidPassword(password, errorMessage)) {
        return false;
    }

    if (userExists(username)) {
        errorMessage = "Username already exists. Please choose another one.";
        return false;
    }

    string hashedRecord;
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

    ifstream input(DATA_FILE);
    if (!input.is_open()) {
        errorMessage = "No user data file found yet.";
        return false;
    }

    string line;
    while (getline(input, line)) {
        string fileUser;
        string fileSecret;
        if (parseUserLine(line, fileUser, fileSecret) && fileUser == username) {
            if (verifyPassword(password, fileSecret)) {
                return true;
            }
            break;
        }
    }

    errorMessage = "Invalid username or password.";
    return false;
}

// Extract a string value for a given JSON key, handling escaped characters (quotes and backslashes)
string extractJsonValue(const string &body, const string &key) {
    string searchKey = "\"" + key + "\"";
    size_t keyPos = body.find(searchKey);
    if (keyPos == string::npos) {
        return "";
    }

    size_t colonPos = body.find(':', keyPos + searchKey.size());
    if (colonPos == string::npos) {
        return "";
    }

    size_t pos = colonPos + 1;
    while (pos < body.size() && isspace(static_cast<unsigned char>(body[pos]))) {
        pos++;
    }

    if (pos >= body.size() || body[pos] != '"') {
        return "";
    }

    pos++; // move past opening quote
    string result;
    while (pos < body.size()) {
        char ch = body[pos];
        if (ch == '\\' && pos + 1 < body.size()) {
            char next = body[pos + 1];
            if (next == '"' || next == '\\' || next == '/') {
                result.push_back(next);
            } else if (next == 'n') {
                result.push_back('\n');
            } else if (next == 'r') {
                result.push_back('\r');
            } else if (next == 't') {
                result.push_back('\t');
            } else {
                result.push_back(next);
            }
            pos += 2;
        } else if (ch == '"') {
            return result;
        } else {
            result.push_back(ch);
            pos++;
        }
    }

    return "";
}

string escapeJson(const string &value) {
    string escaped;
    escaped.reserve(value.size());
    for (char ch : value) {
        if (ch == '"') {
            escaped += "\\\"";
        } else if (ch == '\\') {
            escaped += "\\\\";
        } else {
            escaped.push_back(ch);
        }
    }
    return escaped;
}

HttpRequest parseHttpRequest(const string &buffer) {
    HttpRequest request;
    size_t headerEnd = buffer.find("\r\n\r\n");

    string headerSection = buffer.substr(0, headerEnd == string::npos ? buffer.size() : headerEnd);
    istringstream stream(headerSection);
    string requestLine;
    getline(stream, requestLine);

    if (!requestLine.empty() && requestLine.back() == '\r') {
        requestLine.pop_back();
    }

    istringstream requestStream(requestLine);
    requestStream >> request.method >> request.path;

    string line;
    while (getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        size_t colon = line.find(':');
        if (colon != string::npos) {
            string key = toLowerCopy(trim(line.substr(0, colon)));
            string value = trim(line.substr(colon + 1));
            request.headers[key] = value;
        }
    }

    if (headerEnd != string::npos) {
        request.body = buffer.substr(headerEnd + 4);
    }

    return request;
}

string jsonResponse(bool success, const string &message) {
    ostringstream output;
    output << "{\"success\":" << (success ? "true" : "false")
           << ",\"message\":\"" << escapeJson(message) << "\"}";
    return output.str();
}

string getStatusText(int statusCode) {
    if (statusCode == 200) return "OK";
    if (statusCode == 400) return "Bad Request";
    if (statusCode == 401) return "Unauthorized";
    if (statusCode == 404) return "Not Found";
    if (statusCode == 405) return "Method Not Allowed";
    return "OK";
}

string buildHttpResponse(int statusCode, const string &body) {
    ostringstream response;
    response << "HTTP/1.1 " << statusCode << " " << getStatusText(statusCode) << "\r\n";
    response << "Content-Type: application/json\r\n";
    response << "Content-Length: " << body.size() << "\r\n";
    response << "Access-Control-Allow-Origin: *\r\n";
    response << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";
    response << "Access-Control-Allow-Headers: Content-Type\r\n";
    response << "Connection: close\r\n\r\n";
    response << body;
    return response.str();
}

string handleRequest(const HttpRequest &request) {
    cout << "Received request: " << request.method << " " << request.path << endl;

    if (request.method == "OPTIONS") {
        return buildHttpResponse(200, jsonResponse(true, "Preflight OK"));
    }

    if (request.method == "GET") {
        return buildHttpResponse(200, jsonResponse(true, "Backend is running."));
    }

    if (request.method != "POST") {
        return buildHttpResponse(405, jsonResponse(false, "Unsupported request method."));
    }

    string username = trim(extractJsonValue(request.body, "username"));
    string password = extractJsonValue(request.body, "password");

    if (request.path == "/register") {
        string errorMessage;
        bool success = registerUser(username, password, errorMessage);
        if (success) {
            return buildHttpResponse(200, jsonResponse(true, "Registration successful. You can now log in."));
        }
        return buildHttpResponse(400, jsonResponse(false, errorMessage));
    }

    if (request.path == "/login") {
        string errorMessage;
        bool success = loginUser(username, password, errorMessage);
        if (success) {
            return buildHttpResponse(200, jsonResponse(true, "Login successful. Welcome back!"));
        }
        return buildHttpResponse(401, jsonResponse(false, errorMessage));
    }

    return buildHttpResponse(404, jsonResponse(false, "Endpoint not found."));
}

int extractContentLength(const string &headerSection) {
    istringstream stream(headerSection);
    string line;
    while (getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        size_t colon = line.find(':');
        if (colon != string::npos) {
            string key = toLowerCopy(trim(line.substr(0, colon)));
            if (key == "content-length") {
                try {
                    return stoi(trim(line.substr(colon + 1)));
                } catch (...) {
                    return 0;
                }
            }
        }
    }
    return 0;
}

void startServer() {
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        cerr << "Failed to create socket: " << strerror(errno) << endl;
        return;
    }

    int reuse = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (::bind(serverSocket, reinterpret_cast<sockaddr *>(&address), static_cast<socklen_t>(sizeof(address))) < 0) {
        cerr << "Failed to bind server to port " << PORT << ": " << strerror(errno) << endl;
        close(serverSocket);
        return;
    }

    if (listen(serverSocket, 10) < 0) {
        cerr << "Failed to listen on port " << PORT << ": " << strerror(errno) << endl;
        close(serverSocket);
        return;
    }

    cout << "C++ backend listening at http://127.0.0.1:" << PORT << endl;
    cout << "Open the frontend in your browser and submit the forms." << endl;

    while (true) {
        int clientSocket = accept(serverSocket, nullptr, nullptr);
        if (clientSocket < 0) {
            cerr << "Accept failed: " << strerror(errno) << endl;
            continue;
        }

        string requestBuffer;
        while (true) {
            char buffer[4096];
            ssize_t bytesRead = recv(clientSocket, buffer, sizeof(buffer), 0);
            if (bytesRead <= 0) {
                break;
            }

            requestBuffer.append(buffer, bytesRead);

            size_t headerEnd = requestBuffer.find("\r\n\r\n");
            if (headerEnd == string::npos) {
                continue;
            }

            string headerSection = requestBuffer.substr(0, headerEnd);
            int contentLength = extractContentLength(headerSection);
            size_t bodyLength = requestBuffer.size() - (headerEnd + 4);
            if (contentLength <= 0 || bodyLength >= static_cast<size_t>(contentLength)) {
                break;
            }
        }

        HttpRequest request = parseHttpRequest(requestBuffer);
        string response = handleRequest(request);
        send(clientSocket, response.c_str(), response.size(), 0);
        close(clientSocket);
    }
}

int main() {
    startServer();
    return 0;
}
