# Simple Login and Registration System

## Project Overview
This is a beginner-friendly project demonstrating a basic Login and Registration System. 
The project features two completely separate components:
1. **Frontend**: A mock UI built with HTML, CSS, and JavaScript.
2. **Backend**: A working logic application built in C++.

> **Important**: As per the requirements, there are no APIs connecting the frontend and backend. They are completely separate entities. The frontend simulates the UI validation, and the backend console application handles the actual logic and file storage.

## Project Structure
- `index.html`: The structure of the login and registration page.
- `style.css`: Basic styling to make the UI look clean and presentable.
- `script.js`: JavaScript logic to validate empty fields and show UI messages.
- `login_system.cpp`: The C++ backend logic that actually handles the file storage, user registration, and authentication.
- `users.txt`: A simple text database file where credentials are saved by the C++ program.

---

## How It Works (Step-by-Step)

### Frontend (HTML/CSS/JS)
1. The user opens `index.html` in a web browser.
2. They see a form for Login and another for Registration.
3. If they leave any field empty and click submit, the `script.js` catches it and shows an error message.
4. Because there is no backend API connected, valid inputs will simply show a success message on the screen, simulating the UI behavior.

### Backend (C++)
1. The C++ program runs in a terminal/console.
2. It displays a menu asking the user to either `Register` (1), `Login` (2), or `Exit` (3).
3. **Registration Logic**:
   - Asks for a username and password.
   - Opens `users.txt` in read mode (`ifstream`) to check if the username already exists.
   - If it exists, it shows an error.
   - If it is unique, it opens `users.txt` in append mode (`ofstream` with `ios::app`) and saves `username password` on a new line.
4. **Login Logic**:
   - Asks for a username and password.
   - Opens `users.txt` in read mode.
   - Loops through each line checking if the inputted username and password match any saved record.
   - If they match, it prints a success message. If not, it prints an invalid credentials message.

### File Handling Concept Used
We used simple text file storage using the C++ `<fstream>` library:
- **`ifstream` (Input File Stream)**: Used to read data from `users.txt` to verify logins and check for duplicate usernames.
- **`ofstream` (Output File Stream)**: Used to write data to `users.txt`. We open it with `ios::app` (append mode) so that new users are added to the end of the file instead of overwriting existing users.

---

## How to Run the Project

### Running the Frontend
1. Locate the `index.html` file in your project folder.
2. Double-click it, or right-click and open it in any modern web browser (Chrome, Firefox, Safari).
3. Try entering empty/filled values to test the JavaScript validation.

### Running the Backend (C++)
To run the C++ logic, you will need a C++ compiler (like g++) installed on your computer.
1. Open your terminal or command prompt.
2. Navigate to the project folder where `login_system.cpp` is located.
3. Compile the code using the following command:
   ```bash
   g++ login_system.cpp -o login_system
   ```
4. Run the compiled program:
   - On Windows: `login_system.exe`
   - On Mac/Linux: `./login_system`
5. Follow the on-screen menu to register and login users!
