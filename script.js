const API_BASE_URL = 'http://127.0.0.1:8080';

const loginForm = document.getElementById('loginForm');
const loginUsernameInput = document.getElementById('loginUsername');
const loginPasswordInput = document.getElementById('loginPassword');
const loginMessage = document.getElementById('loginMessage');

const registerForm = document.getElementById('registerForm');
const regUsernameInput = document.getElementById('regUsername');
const regPasswordInput = document.getElementById('regPassword');
const regMessage = document.getElementById('regMessage');

function showMessage(element, message, type) {
    element.textContent = message;
    element.className = `message ${type}`;
}

async function sendRequest(endpoint, payload) {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
    });

    return response.json();
}

loginForm.addEventListener('submit', async function(event) {
    event.preventDefault();

    const username = loginUsernameInput.value.trim();
    const password = loginPasswordInput.value.trim();

    if (username === '' || password === '') {
        showMessage(loginMessage, 'Please enter both username and password.', 'error');
        return;
    }

    try {
        const data = await sendRequest('/login', { username, password });
        showMessage(loginMessage, data.message, data.success ? 'success' : 'error');
    } catch (error) {
        showMessage(loginMessage, 'Unable to reach the C++ backend. Make sure it is running.', 'error');
    }
});

registerForm.addEventListener('submit', async function(event) {
    event.preventDefault();

    const username = regUsernameInput.value.trim();
    const password = regPasswordInput.value.trim();

    if (username === '' || password === '') {
        showMessage(regMessage, 'Username and password cannot be empty.', 'error');
        return;
    }

    try {
        const data = await sendRequest('/register', { username, password });
        showMessage(regMessage, data.message, data.success ? 'success' : 'error');
    } catch (error) {
        showMessage(regMessage, 'Unable to reach the C++ backend. Make sure it is running.', 'error');
    }
});
