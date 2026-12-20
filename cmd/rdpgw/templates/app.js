// RDP Gateway Web Interface
let userInfo = null;

// Theme handling - SVG logo works for both light and dark modes
function updateLogo() {
    const logoImage = document.getElementById('logoImage');
    if (logoImage) {
        logoImage.src = '/assets/icon.svg';
    }
}

// Configuration
const config = {
    progressAnimationDuration: 2000, // ms for progress bar animation
};

// Get user initials for avatar
function getUserInitials(name) {
    return name.split(' ').map(word => word.charAt(0)).slice(0, 2).join('').toUpperCase() || 'U';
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
            document.getElementById('userAvatar').textContent = getUserInitials(userInfo.username);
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

// The search box is shown when the list has more than this many servers.
const searchMinServers = 5;

// Servers of the last load, so that the search can filter them again.
let allServers = [];

// Returns the servers that match every word of the query, ignoring case.
// A word matches the name, the description or the address of a server.
function filterServers(servers, query) {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length === 0) {
        return servers;
    }
    return servers.filter(server => {
        const text = [server.name, server.description, server.address]
            .filter(Boolean).join(' ').toLowerCase();
        return words.every(word => text.includes(word));
    });
}

// Create one server card. Text is set with textContent, so a name cannot add markup.
function createServerCard(server) {
    const card = document.createElement('div');
    card.className = 'server-card';

    const content = document.createElement('div');
    content.className = 'server-content';

    const icon = document.createElement('div');
    icon.className = 'server-icon';
    const img = document.createElement('img');
    img.src = '/assets/connect.svg';
    img.alt = '';
    icon.appendChild(img);

    const info = document.createElement('div');
    info.className = 'server-info';
    const name = document.createElement('div');
    name.className = 'server-name';
    name.textContent = server.name;
    const description = document.createElement('div');
    description.className = 'server-description';
    description.textContent = server.description || '';
    info.append(name, description);

    content.append(icon, info);

    const connectButton = document.createElement('button');
    connectButton.className = 'server-connect-button';
    connectButton.textContent = `Connect to ${server.name}`;
    connectButton.onclick = (e) => {
        e.stopPropagation();
        connectToServer(server, connectButton);
    };

    card.append(content, connectButton);
    return card;
}

// Render servers in the grid, filtered by the text in the search box
function renderServers(servers) {
    allServers = servers;
    applyFilter();
}

// Draw the cards that match the search box
function applyFilter() {
    const grid = document.getElementById('serversGrid');
    const searchBox = document.getElementById('searchBox');
    const search = document.getElementById('serverSearch');
    const count = document.getElementById('searchCount');
    const noResults = document.getElementById('noResults');

    const showSearch = allServers.length > searchMinServers;
    searchBox.hidden = !showSearch;
    const query = showSearch ? search.value : '';
    const shown = filterServers(allServers, query);

    grid.innerHTML = '';
    shown.forEach(server => grid.appendChild(createServerCard(server)));

    noResults.hidden = shown.length > 0 || allServers.length === 0;
    count.textContent = query.trim() ? `${shown.length} of ${allServers.length}` : '';
}

// Search box: filter while typing, Enter connects when one server is left,
// Escape clears. "/" jumps to the search box.
function initSearch() {
    const search = document.getElementById('serverSearch');
    search.addEventListener('input', applyFilter);
    search.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            search.value = '';
            applyFilter();
        } else if (e.key === 'Enter') {
            const buttons = document.querySelectorAll('#serversGrid .server-connect-button');
            if (buttons.length === 1) {
                buttons[0].click();
            }
        }
    });
    document.addEventListener('keydown', (e) => {
        const tag = (e.target.tagName || '').toLowerCase();
        if (e.key === '/' && tag !== 'input' && tag !== 'textarea' && !document.getElementById('searchBox').hidden) {
            e.preventDefault();
            search.focus();
        }
    });
}


// Show error message
function showError(message) {
    const errorDiv = document.getElementById('error');
    errorDiv.textContent = message;
    errorDiv.style.display = 'block';
    hideSuccess();
}

// Hide error message
function hideError() {
    document.getElementById('error').style.display = 'none';
}

// Show success message
function showSuccess(message) {
    const successDiv = document.getElementById('success');
    successDiv.textContent = message;
    successDiv.style.display = 'block';
    hideError();
}

// Hide success message
function hideSuccess() {
    document.getElementById('success').style.display = 'none';
}

// Animate progress bar
function animateProgress(duration = config.progressAnimationDuration) {
    const progressFill = document.getElementById('progressFill');
    progressFill.style.width = '0%';

    let startTime = null;
    function animate(currentTime) {
        if (!startTime) startTime = currentTime;
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);

        progressFill.style.width = (progress * 100) + '%';

        if (progress < 1) {
            requestAnimationFrame(animate);
        }
    }
    requestAnimationFrame(animate);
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
async function connectToServer(server, button) {
    if (!server) return;

    hideError();
    hideSuccess();

    const originalButtonText = button.textContent;
    const loading = document.getElementById('loading');

    // Update UI for loading state
    button.disabled = true;
    button.textContent = 'Downloading...';
    loading.style.display = 'block';

    // Start progress animation
    animateProgress();

    try {
        // Build the RDP download URL
        let url = '/connect';
        if (server.address) {
            url += '?host=' + encodeURIComponent(server.address);
        }

        // Wait a moment for better UX
        await new Promise(resolve => setTimeout(resolve, 500));

        // Download the RDP file
        await downloadRDPFile(url);
        showSuccess('RDP file downloaded. Please open it with your RDP client.');

        // Reset UI after a delay
        setTimeout(() => {
            button.disabled = false;
            button.textContent = originalButtonText;
            loading.style.display = 'none';
        }, 2000);

    } catch (error) {
        console.error('Connection error:', error);
        showError('Failed to download RDP file. Please try again.');

        // Reset UI immediately on error
        button.disabled = false;
        button.textContent = originalButtonText;
        loading.style.display = 'none';
    }
}


// Initialize the application
document.addEventListener('DOMContentLoaded', async () => {
    // Set initial logo based on theme
    updateLogo();
    initSearch();

    // Load data
    await loadUserInfo();
    await loadServers();

    // No additional event handlers needed - buttons are handled in renderServers
});

// Handle visibility change (for auto-refresh when tab becomes visible)
document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
        // Refresh server list when tab becomes visible
        loadServers();
    }
});