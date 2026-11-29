#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

using namespace std;

const int PORT = 8080;
const string DATA_FILE = "users.txt";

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

bool isValidPassword(const string &password) {
    return password.size() >= 4;
}

bool userExists(const string &username) {
    ifstream input(DATA_FILE);
    if (!input.is_open()) {
        return false;
    }

    string fileUser;
    string filePass;
    while (input >> fileUser >> filePass) {
        if (fileUser == username) {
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

    if (!isValidPassword(password)) {
        errorMessage = "Password must be at least 4 characters long.";
        return false;
    }

    if (userExists(username)) {
        errorMessage = "Username already exists. Please choose another one.";
        return false;
    }

    ofstream output(DATA_FILE, ios::app);
    if (!output.is_open()) {
        errorMessage = "Could not open the user data file.";
        return false;
    }

    output << username << " " << password << endl;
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

    string fileUser;
    string filePass;
    while (input >> fileUser >> filePass) {
        if (fileUser == username && filePass == password) {
            return true;
        }
    }

    errorMessage = "Invalid username or password.";
    return false;
}

string extractJsonValue(const string &body, const string &key) {
    string searchKey = "\"" + key + "\"";
    size_t keyPos = body.find(searchKey);
    if (keyPos == string::npos) {
        return "";
    }

    size_t colonPos = body.find(':', keyPos);
    if (colonPos == string::npos) {
        return "";
    }

    size_t start = body.find('"', colonPos);
    if (start == string::npos) {
        return "";
    }

    size_t end = body.find('"', start + 1);
    if (end == string::npos) {
        return "";
    }

    return body.substr(start + 1, end - start - 1);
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
            string key = trim(line.substr(0, colon));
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
    output << "{\"success\":" << (success ? "true" : "false") << ",\"message\":\"" << message << "\"}";
    return output.str();
}

string buildHttpResponse(int statusCode, const string &body) {
    ostringstream response;
    response << "HTTP/1.1 " << statusCode << " OK\r\n";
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

    string username = extractJsonValue(request.body, "username");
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
            size_t contentLengthPos = headerSection.find("Content-Length:");
            int contentLength = 0;
            if (contentLengthPos != string::npos) {
                string lengthValue = headerSection.substr(contentLengthPos + 15);
                contentLength = stoi(trim(lengthValue));
            }

            size_t bodyLength = requestBuffer.size() - (headerEnd + 4);
            if (contentLength == 0 || bodyLength >= static_cast<size_t>(contentLength)) {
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
