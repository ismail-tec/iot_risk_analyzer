let stats = {
    total: 0,
    critical: 0,
    confidenceSum: 0
};

let allResults = [];
let apiKey = "secret-iot-key";
let riskChart = null;

function switchView(viewName) {
    // Hide all views
    document.querySelectorAll('.view').forEach(v => v.style.display = 'none');
    // Show target view
    document.getElementById('view-' + viewName).style.display = 'block';
    // Update nav links
    document.querySelectorAll('nav li').forEach(li => li.classList.remove('active'));
    document.getElementById('nav-' + viewName).classList.add('active');

    if (viewName === 'devices') refreshDevices();
    if (viewName === 'alerts') refreshAlerts();
    if (viewName === 'ml') initChart();
}

async function analyzeLog() {
    const logData = {
        device_id: document.getElementById('deviceId').value,
        ip_address: "192.168.1.100",
        mac_address: "00:1A:2B:3C:4D:5E",
        port: parseInt(document.getElementById('port').value),
        protocol: "TCP",
        bytes_sent: 500,
        bytes_received: 1000,
        failed_attempts: parseInt(document.getElementById('failedAttempts').value),
        location: "US"
    };

    try {
        const response = await fetch('/api/v1/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-KEY': apiKey
            },
            body: JSON.stringify(logData)
        });

        if (!response.ok) {
            const err = await response.json();
            alert("Validation Error: " + JSON.stringify(err.detail));
            return;
        }

        const result = await response.json();
        allResults.unshift(result);
        updateStats(result);
        renderActivityTable();
    } catch (error) {
        console.error("API Error:", error);
    }
}

function updateStats(result) {
    stats.total++;
    if (['HIGH', 'CRITICAL'].includes(result.risk_level)) stats.critical++;
    stats.confidenceSum += result.confidence;

    document.getElementById('totalAnalyzed').innerText = stats.total;
    document.getElementById('criticalAlerts').innerText = stats.critical;
    document.getElementById('avgConfidence').innerText = (stats.confidenceSum / stats.total * 100).toFixed(1) + "%";
}

function renderActivityTable() {
    const tbody = document.querySelector('#activityTable tbody');
    tbody.innerHTML = '';
    allResults.slice(0, 10).forEach(res => {
        const row = tbody.insertRow();
        const badgeClass = `badge-${res.risk_level.toLowerCase()}`;
        row.innerHTML = `
            <td>${new Date(res.timestamp).toLocaleTimeString()}</td>
            <td>${res.device_id}</td>
            <td><span class="badge ${badgeClass}">${res.risk_level}</span></td>
            <td>${res.risk_score}</td>
            <td>${res.anomalies_detected.join(', ')}</td>
        `;
    });
}

async function refreshDevices() {
    try {
        const response = await fetch('/api/v1/devices', { headers: { 'X-API-KEY': apiKey } });
        const devices = await response.json();
        const tbody = document.querySelector('#devicesTable tbody');
        tbody.innerHTML = '';
        devices.forEach(d => {
            const row = tbody.insertRow();
            const badgeClass = `badge-${d.risk_level.toLowerCase()}`;
            row.innerHTML = `
                <td>${d.device_id}</td>
                <td>${d.type}</td>
                <td><span class="badge ${badgeClass}">${d.risk_level}</span></td>
                <td>${new Date(d.last_activity).toLocaleString()}</td>
            `;
        });
    } catch (e) { console.error(e); }
}

async function refreshAlerts() {
    try {
        const response = await fetch('/api/v1/alerts', { headers: { 'X-API-KEY': apiKey } });
        const data = await response.json();
        const tbody = document.querySelector('#alertsTable tbody');
        tbody.innerHTML = '';
        data.alerts.forEach(a => {
            const row = tbody.insertRow();
            const badgeClass = `badge-${a.risk_level.toLowerCase()}`;
            row.innerHTML = `
                <td>${new Date(a.timestamp).toLocaleTimeString()}</td>
                <td>${a.device_id}</td>
                <td><span class="badge ${badgeClass}">${a.risk_level}</span></td>
                <td>${a.description}</td>
            `;
        });
    } catch (e) { console.error(e); }
}

function initChart() {
    if (typeof Chart === 'undefined') {
        console.error("Chart.js not loaded. Check internet connection.");
        return;
    }
    const canvas = document.getElementById('riskChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const counts = { 'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0 };
    allResults.forEach(r => counts[r.risk_level]++);

    if (riskChart) riskChart.destroy();
    riskChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: Object.keys(counts),
            datasets: [{
                label: 'Log Count',
                data: Object.values(counts),
                backgroundColor: ['#22c55e', '#f59e0b', '#f97316', '#ef4444']
            }]
        },
        options: {
            scales: { y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.1)' } } }
        }
    });
}

function updateApiKey() {
    apiKey = document.getElementById('apiKeySetting').value;
    alert("API Key updated successfully. All future requests will use the new key.");
}

// WebSocket for live streaming
const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
const ws = new WebSocket(`${protocol}//${window.location.host}/api/v1/ws/alerts`);
ws.onmessage = function(event) {
    const alertData = JSON.parse(event.data);
    console.log("LIVE ALERT:", alertData);
};
