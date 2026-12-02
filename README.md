# Login and Registration System

## Overview
This project now uses a C++ backend to handle real registration and login requests from the existing HTML, CSS, and JavaScript frontend. The UI and styling remain the same; only the JavaScript now sends requests to the backend.

## Project Structure
- `index.html`: The existing frontend page.
- `style.css`: Existing styling.
- `script.js`: Frontend logic that sends login and registration requests to the C++ backend.
- `login_system.cpp`: The C++ backend server that listens on port 8080 and stores users in `users.txt` using salted PBKDF2-HMAC-SHA256 hashes (via macOS CommonCrypto).
- `users.txt`: Text file storing `<username> pbkdf2$<saltHex>$<hashHex>` records (with fallback verification for legacy lines).
- `Makefile`: Helper commands to compile and run the backend.

## How It Works
1. The browser opens `index.html`.
2. The user submits either the login form or the registration form.
3. JavaScript sends the submitted values to the C++ backend using HTTP POST requests.
4. The C++ backend validates the input and either:
   - saves the new user to `users.txt`, or
   - checks the existing credentials and allows login.
5. A success or error message is shown back in the browser.

## Backend Features
- User registration
- User login
- Duplicate username detection
- Invalid credential error messages
- Input validation
- File-based storage using `fstream`

## Running the Backend
You need a C++ compiler such as `g++`.

### 1) Compile the backend
```bash
make
```

### 2) Start the backend server
```bash
./login_system
```

The backend will start and print:
```bash
C++ backend listening at http://127.0.0.1:8080
```

## Running the Frontend
Open `index.html` in your browser.

Make sure the C++ backend is already running before you submit the forms.

## Manual API Test
You can also test the backend directly with `curl`:

### Register a user
```bash
curl -X POST http://127.0.0.1:8080/register \
  -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"1234"}'
```

### Login a user
```bash
curl -X POST http://127.0.0.1:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"1234"}'
```

## Why a Small C++ HTTP Server Was Used
A full web framework was not required for this beginner project. A simple HTTP server built with standard C++ sockets keeps the project dependency-free and easy to understand, while still letting the browser communicate with the backend.
