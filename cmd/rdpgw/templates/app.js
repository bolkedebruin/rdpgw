// RDP Gateway Web Interface
let userInfo = null;

const defaultPort = '3389';

// Get user initials for the name of the downloaded file
function getUserInitials(name) {
    return name.split(' ').map(word => word.charAt(0)).slice(0, 2).join('').toUpperCase() || 'U';
}

// Split "host:port" into its parts. A value without a port has an empty port.
function splitHostPort(value) {
    const match = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(value || '');
    return match ? { host: match[1], port: match[2] } : { host: value || '', port: '' };
}

// The name of a host as a person reads it: no port when the port is 3389
function displayName(value) {
    const { host, port } = splitHostPort(value);
    return port && port !== defaultPort ? `${host}:${port}` : host;
}

// Check if response indicates authentication failure and redirect to login if needed
async function handleAuthenticationError(response) {
    // Check if we got HTML instead of JSON (indicates OIDC redirect to login)
    const contentType = response.headers.get('content-type');
    if (contentType && contentType.includes('text/html')) {
        // Session expired - redirect to root to trigger OIDC authentication flow
        window.location.href = '/';
        return true;
    }

    // Also check for explicit auth errors
    if (response.status === 401 || response.status === 403) {
        window.location.href = '/';
        return true;
    }

    return false;
}

// Load user information
async function loadUserInfo() {
    try {
        const response = await fetch('/api/v1/user');
        if (response.ok) {
            userInfo = await response.json();
            document.getElementById('username').textContent = userInfo.username;
        } else if (await handleAuthenticationError(response)) {
            // Authentication error handled, no need to show error message
            return;
        } else {
            throw new Error('Failed to load user info');
        }
    } catch (error) {
        showError('Failed to load user information');
    }
}

// Load available servers
async function loadServers() {
    try {
        const response = await fetch('/api/v1/hosts');
        if (response.ok) {
            const servers = await response.json();
            renderServers(servers);
        } else if (await handleAuthenticationError(response)) {
            // Authentication error handled, no need to show error message
            return;
        } else {
            throw new Error('Failed to load servers');
        }
    } catch (error) {
        showError('Failed to load available servers');
    }
}

// Render one row for each server. The row is the button.
// The text comes from the host list, so it is set with textContent and never as HTML.
function renderServers(servers) {
    const list = document.getElementById('hostList');
    list.replaceChildren();

    if (!servers.length) {
        const empty = document.createElement('li');
        empty.className = 'empty';
        empty.textContent = 'No servers are available.';
        list.appendChild(empty);
        return;
    }

    servers.forEach(server => {
        const name = displayName(server.name);
        const address = displayName(server.address);

        const item = document.createElement('li');
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'host-button';

        const text = document.createElement('span');
        text.className = 'host-text';

        const nameEl = document.createElement('span');
        nameEl.className = 'host-name';
        nameEl.textContent = name;
        text.appendChild(nameEl);

        // Show the address only when it is not the name
        if (address && address !== name) {
            const addressEl = document.createElement('span');
            addressEl.className = 'host-address';
            addressEl.textContent = address;
            text.appendChild(addressEl);
        }

        const action = document.createElement('span');
        action.className = 'host-action';
        action.textContent = 'Connect';

        button.append(text, action);
        button.onclick = () => connectToServer(server, button, action);
        item.appendChild(button);
        list.appendChild(item);
    });
}

// Show error message
function showError(message) {
    const errorDiv = document.getElementById('error');
    errorDiv.textContent = message;
    errorDiv.hidden = false;
    hideSuccess();
}

// Hide error message
function hideError() {
    document.getElementById('error').hidden = true;
}

// Show a status message
function showSuccess(message) {
    const successDiv = document.getElementById('success');
    successDiv.textContent = message;
    successDiv.hidden = false;
    hideError();
}

// Hide the status message
function hideSuccess() {
    document.getElementById('success').hidden = true;
}

// Generate filename with user initials and random prefix
function generateFilename() {
    if (!userInfo) return 'connection.rdp';

    const initials = getUserInitials(userInfo.username);
    const randomStr = Math.random().toString(36).substring(2, 8).toUpperCase();
    return `${initials}_${randomStr}.rdp`;
}

// Download RDP file
async function downloadRDPFile(url) {
    // First check if the download URL is accessible to detect authentication errors
    try {
        const checkResponse = await fetch(url, { method: 'HEAD' });
        if (await handleAuthenticationError(checkResponse)) {
            return; // Will redirect to login
        }
        if (!checkResponse.ok) {
            throw new Error(`Download failed: ${checkResponse.status}`);
        }
    } catch (error) {
        // If HEAD request fails, still try the download - might be a CORS issue
        console.warn('HEAD request failed, proceeding with download:', error);
    }

    // Proceed with download
    const link = document.createElement('a');
    link.href = url;
    link.download = generateFilename();
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}

// Connect to server
async function connectToServer(server, button, action) {
    if (!server) return;

    hideError();
    hideSuccess();

    // The page cannot measure the progress of the download, so it shows a text and no bar.
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    action.textContent = 'Preparing…';
    showSuccess(document.getElementById('success').dataset.preparing || 'Preparing your connection...');

    try {
        // Build the RDP download URL
        let url = '/connect';
        if (server.address) {
            url += '?host=' + encodeURIComponent(server.address);
        }

        await downloadRDPFile(url);
        showSuccess('RDP file downloaded. Please open it with your RDP client.');
    } catch (error) {
        console.error('Connection error:', error);
        showError('Failed to download RDP file. Please try again.');
    } finally {
        button.disabled = false;
        button.removeAttribute('aria-busy');
        action.textContent = 'Connect';
    }
}

// Initialize the application
document.addEventListener('DOMContentLoaded', async () => {
    await loadUserInfo();
    await loadServers();
});

// Handle visibility change (for auto-refresh when tab becomes visible)
document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
        // Refresh server list when tab becomes visible
        loadServers();
    }
});
