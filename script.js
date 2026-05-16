// Select login form elements
const loginForm = document.getElementById('loginForm');
const loginUsernameInput = document.getElementById('loginUsername');
const loginPasswordInput = document.getElementById('loginPassword');
const loginMessage = document.getElementById('loginMessage');

// Select registration form elements
const registerForm = document.getElementById('registerForm');
const regUsernameInput = document.getElementById('regUsername');
const regPasswordInput = document.getElementById('regPassword');
const regMessage = document.getElementById('regMessage');

// Handle Login Form Submission
loginForm.addEventListener('submit', function(event) {
    // Prevent the page from reloading
    event.preventDefault();

    // Get input values and remove extra spaces
    const username = loginUsernameInput.value.trim();
    const password = loginPasswordInput.value.trim();

    // Validation: Check if fields are empty
    if (username === '' || password === '') {
        loginMessage.textContent = 'Please enter both username and password.';
        loginMessage.className = 'message error';
    } else {
        // Basic simulation of logic (Since no API is used)
        loginMessage.textContent = 'Login submitted! (Check C++ backend for actual logic)';
        loginMessage.className = 'message success';
    }
});

// Handle Registration Form Submission
registerForm.addEventListener('submit', function(event) {
    // Prevent the page from reloading
    event.preventDefault();

    // Get input values and remove extra spaces
    const username = regUsernameInput.value.trim();
    const password = regPasswordInput.value.trim();

    // Validation: Check if fields are empty
    if (username === '' || password === '') {
        regMessage.textContent = 'Username and password cannot be empty.';
        regMessage.className = 'message error';
    } else {
        // Basic simulation of logic
        regMessage.textContent = 'Registration submitted! (Check C++ backend for actual logic)';
        regMessage.className = 'message success';
    }
});
