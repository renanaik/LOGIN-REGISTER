#include <iostream>
#include <fstream>
#include <string>

using namespace std;

// Function declarations
void registerUser();
bool loginUser();

int main() {
    int choice;

    // Main menu loop
    while (true) {
        cout << "\n=== Login & Registration System ===" << endl;
        cout << "1. Register" << endl;
        cout << "2. Login" << endl;
        cout << "3. Exit" << endl;
        cout << "Enter your choice: ";
        cin >> choice;

        // Handle user choice using conditional statements
        if (choice == 1) {
            registerUser();
        } else if (choice == 2) {
            bool success = loginUser();
            if (success) {
                cout << "\n[SUCCESS] Login successful! Welcome to the system." << endl;
            } else {
                cout << "\n[ERROR] Invalid username or password. Please try again." << endl;
            }
        } else if (choice == 3) {
            cout << "Exiting the program. Goodbye!" << endl;
            break; // Exit the loop and end the program
        } else {
            cout << "\n[ERROR] Invalid choice. Please enter 1, 2, or 3." << endl;
        }
    }

    return 0;
}

// Function to handle user registration
void registerUser() {
    string username, password, fileUser, filePass;
    bool userExists = false;

    cout << "\n--- Registration ---" << endl;
    cout << "Enter a new username: ";
    cin >> username;
    cout << "Enter a new password: ";
    cin >> password;

    // Validation: Simple check to ensure not empty (cin handles basic word input)
    if (username.empty() || password.empty()) {
        cout << "[ERROR] Username and password cannot be empty." << endl;
        return;
    }

    // Read the file to check if username already exists
    ifstream readObj("users.txt");
    if (readObj.is_open()) {
        // Read file line by line (username and password separated by space)
        while (readObj >> fileUser >> filePass) {
            if (fileUser == username) {
                userExists = true;
                break; // Stop searching if found
            }
        }
        readObj.close(); // Always close the file after reading
    }

    if (userExists) {
        cout << "[ERROR] Username already exists! Please try a different one." << endl;
    } else {
        // Open file in append mode to add new user without deleting old ones
        ofstream writeObj("users.txt", ios::app);
        if (writeObj.is_open()) {
            writeObj << username << " " << password << endl; // Save credentials
            writeObj.close();
            cout << "[SUCCESS] Registration successful! You can now login." << endl;
        } else {
            cout << "[ERROR] Could not open file to save data." << endl;
        }
    }
}

// Function to handle user login
bool loginUser() {
    string username, password, fileUser, filePass;

    cout << "\n--- Login ---" << endl;
    cout << "Enter username: ";
    cin >> username;
    cout << "Enter password: ";
    cin >> password;

    // Read the file to verify credentials
    ifstream readObj("users.txt");
    if (readObj.is_open()) {
        // Loop through the file and compare credentials
        while (readObj >> fileUser >> filePass) {
            if (fileUser == username && filePass == password) {
                readObj.close();
                return true; // Credentials match
            }
        }
        readObj.close(); // Close file if no match found
    } else {
        cout << "[ERROR] Could not open file or no users registered yet." << endl;
    }

    return false; // Return false if login failed
}
