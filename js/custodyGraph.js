/**
 * Chain of Custody Visualizer - Interactive Directed Graph
 */

let custodyGraph = {
    nodes: [],
    edges: [],
    canvas: null,
    ctx: null,
    selectedNode: null,
    zoom: 1,
    offsetX: 0,
    offsetY: 0,
    isDragging: false,
    dragStartX: 0,
    dragStartY: 0
};

function initCustodyGraph(custodyData) {
    custodyGraph.canvas = document.getElementById('custodyCanvas');
    if (!custodyGraph.canvas) return;
    
    custodyGraph.ctx = custodyGraph.canvas.getContext('2d');
    
    // Process custody data into nodes and edges
    processCustodyData(custodyData);
    
    // Set canvas size
    resizeCanvas();
    
    // Draw graph
    drawGraph();
    
    // Setup event listeners
    setupGraphEvents();
    
    // Update stats
    updateCustodyStats();
}

function processCustodyData(data) {
    custodyGraph.nodes = [];
    custodyGraph.edges = [];
    
    if (!data || data.length === 0) {
        // Sample data for demonstration
        custodyGraph.nodes = [
            { id: 0, label: 'Evidence Seized', timestamp: '2026-06-01 09:00:00', handler: 'Detective Smith', action: 'Seizure', hash: 'a3f2c1...', status: 'verified' },
            { id: 1, label: 'Logged in System', timestamp: '2026-06-01 10:30:00', handler: 'Forensic Analyst', action: 'Registration', hash: 'b4e3d2...', status: 'verified' },
            { id: 2, label: 'Hash Verified', timestamp: '2026-06-01 11:15:00', handler: 'System', action: 'Verification', hash: 'c5f4e3...', status: 'verified' },
            { id: 3, label: 'Analysis Started', timestamp: '2026-06-01 13:00:00', handler: 'AI Engine', action: 'Processing', hash: 'd6g5f4...', status: 'warning' },
            { id: 4, label: 'Report Generated', timestamp: '2026-06-01 15:30:00', handler: 'System', action: 'Export', hash: 'e7h6g5...', status: 'verified' }
        ];
        
        custodyGraph.edges = [
            { from: 0, to: 1, delta: '1h 30m' },
            { from: 1, to: 2, delta: '45m' },
            { from: 2, to: 3, delta: '1h 45m' },
            { from: 3, to: 4, delta: '2h 30m' }
        ];
    } else {
        // Process real data
        for (let i = 0; i < data.length; i++) {
            custodyGraph.nodes.push({
                id: i,
                label: data[i].action || `Step ${i + 1}`,
                timestamp: data[i].timestamp,
                handler: data[i].handler,
                action: data[i].action,
                hash: data[i].hash,
                status: data[i].status || 'verified'
            });
            
            if (i > 0) {
                custodyGraph.edges.push({
                    from: i - 1,
                    to: i,
                    delta: calculateTimeDelta(data[i-1].timestamp, data[i].timestamp)
                });
            }
        }
    }
}

function calculateTimeDelta(start, end) {
    const startTime = new Date(start);
    const endTime = new Date(end);
    const diffMs = endTime - startTime;
    const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
    const diffMins = Math.floor((diffMs % (3600000)) / 60000);
    
    if (diffHours > 0) {
        return `${diffHours}h ${diffMins}m`;
    }
    return `${diffMins}m`;
}

function drawGraph() {
    if (!custodyGraph.ctx) return;
    
    const ctx = custodyGraph.ctx;
    const width = custodyGraph.canvas.width;
    const height = custodyGraph.canvas.height;
    
    ctx.clearRect(0, 0, width, height);
    ctx.save();
    ctx.translate(custodyGraph.offsetX, custodyGraph.offsetY);
    ctx.scale(custodyGraph.zoom, custodyGraph.zoom);
    
    // Calculate node positions (vertical layout)
    const nodeCount = custodyGraph.nodes.length;
    const startY = 100;
    const stepY = (height / custodyGraph.zoom - 200) / Math.max(1, nodeCount - 1);
    
    custodyGraph.nodes.forEach((node, index) => {
        node.x = width / 2 / custodyGraph.zoom;
        node.y = startY + index * stepY;
    });
    
    // Draw edges first
    custodyGraph.edges.forEach(edge => {
        const fromNode = custodyGraph.nodes[edge.from];
        const toNode = custodyGraph.nodes[edge.to];
        
        if (fromNode && toNode) {
            drawEdge(fromNode, toNode, edge.delta);
        }
    });
    
    // Draw nodes
    custodyGraph.nodes.forEach(node => {
        drawNode(node);
    });
    
    ctx.restore();
}

function drawEdge(from, to, label) {
    const ctx = custodyGraph.ctx;
    
    ctx.beginPath();
    ctx.moveTo(from.x, from.y);
    ctx.lineTo(to.x, to.y);
    
    // Check for gaps (> 4 hours)
    const isGap = label && (parseInt(label) > 4 || label.includes('h') && parseInt(label) > 4);
    ctx.strokeStyle = isGap ? '#ef4444' : '#3b82f6';
    ctx.lineWidth = 2;
    ctx.stroke();
    
    // Draw arrow
    const angle = Math.atan2(to.y - from.y, to.x - from.x);
    const arrowSize = 10;
    const arrowX = to.x - arrowSize * Math.cos(angle);
    const arrowY = to.y - arrowSize * Math.sin(angle);
    
    ctx.beginPath();
    ctx.moveTo(arrowX, arrowY);
    ctx.lineTo(arrowX - 5 * Math.sin(angle), arrowY + 5 * Math.cos(angle));
    ctx.lineTo(arrowX + 5 * Math.sin(angle), arrowY - 5 * Math.cos(angle));
    ctx.fillStyle = isGap ? '#ef4444' : '#3b82f6';
    ctx.fill();
    
    // Draw label
    const midX = (from.x + to.x) / 2;
    const midY = (from.y + to.y) / 2 - 10;
    ctx.font = '10px monospace';
    ctx.fillStyle = isGap ? '#ef4444' : '#64748b';
    ctx.fillText(label, midX, midY);
}

function drawNode(node) {
    const ctx = custodyGraph.ctx;
    const radius = 30;
    
    // Node circle
    ctx.beginPath();
    ctx.arc(node.x, node.y, radius, 0, 2 * Math.PI);
    
    // Status-based colors
    if (node.status === 'warning') {
        ctx.fillStyle = 'rgba(245, 158, 11, 0.2)';
        ctx.strokeStyle = '#f59e0b';
    } else if (node.status === 'critical') {
        ctx.fillStyle = 'rgba(239, 68, 68, 0.2)';
        ctx.strokeStyle = '#ef4444';
    } else {
        ctx.fillStyle = 'rgba(59, 130, 246, 0.15)';
        ctx.strokeStyle = '#3b82f6';
    }
    
    ctx.fill();
    ctx.stroke();
    
    // Node label
    ctx.font = '10px monospace';
    ctx.fillStyle = '#e2e8f0';
    ctx.textAlign = 'center';
    ctx.fillText(node.label, node.x, node.y - 15);
    
    // Timestamp
    ctx.font = '8px monospace';
    ctx.fillStyle = '#64748b';
    ctx.fillText(node.timestamp?.split(' ')[1] || '', node.x, node.y + 5);
    
    // Handler
    ctx.font = '8px monospace';
    ctx.fillStyle = '#10b981';
    ctx.fillText(node.handler?.substring(0, 12) || '', node.x, node.y + 20);
    
    // Warning indicator for gaps
    if (node.status === 'warning') {
        ctx.beginPath();
        ctx.arc(node.x + 25, node.y - 25, 8, 0, 2 * Math.PI);
        ctx.fillStyle = '#f59e0b';
        ctx.fill();
        ctx.fillStyle = 'white';
        ctx.font = 'bold 10px monospace';
        ctx.fillText('!', node.x + 25, node.y - 22);
    }
}

function setupGraphEvents() {
    if (!custodyGraph.canvas) return;
    
    custodyGraph.canvas.addEventListener('wheel', (e) => {
        e.preventDefault();
        const delta = e.deltaY > 0 ? 0.9 : 1.1;
        custodyGraph.zoom = Math.min(2, Math.max(0.5, custodyGraph.zoom * delta));
        drawGraph();
    });
    
    custodyGraph.canvas.addEventListener('mousedown', (e) => {
        custodyGraph.isDragging = true;
        custodyGraph.dragStartX = e.clientX - custodyGraph.offsetX;
        custodyGraph.dragStartY = e.clientY - custodyGraph.offsetY;
        custodyGraph.canvas.style.cursor = 'grabbing';
    });
    
    window.addEventListener('mousemove', (e) => {
        if (custodyGraph.isDragging) {
            custodyGraph.offsetX = e.clientX - custodyGraph.dragStartX;
            custodyGraph.offsetY = e.clientY - custodyGraph.dragStartY;
            drawGraph();
        }
    });
    
    window.addEventListener('mouseup', () => {
        custodyGraph.isDragging = false;
        if (custodyGraph.canvas) {
            custodyGraph.canvas.style.cursor = 'grab';
        }
    });
    
    custodyGraph.canvas.addEventListener('click', (e) => {
        const rect = custodyGraph.canvas.getBoundingClientRect();
        const mouseX = (e.clientX - rect.left - custodyGraph.offsetX) / custodyGraph.zoom;
        const mouseY = (e.clientY - rect.top - custodyGraph.offsetY) / custodyGraph.zoom;
        
        // Find clicked node
        let clickedNode = null;
        for (const node of custodyGraph.nodes) {
            const dx = mouseX - node.x;
            const dy = mouseY - node.y;
            const distance = Math.sqrt(dx * dx + dy * dy);
            if (distance <= 30) {
                clickedNode = node;
                break;
            }
        }
        
        if (clickedNode) {
            showNodeDetails(clickedNode);
        }
    });
}

function showNodeDetails(node) {
    const panel = document.getElementById('custodyDetailsPanel');
    const nodeLabel = document.getElementById('detailNodeLabel');
    const nodeTimestamp = document.getElementById('detailTimestamp');
    const nodeHandler = document.getElementById('detailHandler');
    const nodeAction = document.getElementById('detailAction');
    const nodeHash = document.getElementById('detailHash');
    const nodeStatus = document.getElementById('detailStatus');
    
    if (panel) panel.classList.remove('hidden');
    if (nodeLabel) nodeLabel.textContent = node.label;
    if (nodeTimestamp) nodeTimestamp.textContent = node.timestamp;
    if (nodeHandler) nodeHandler.textContent = node.handler;
    if (nodeAction) nodeAction.textContent = node.action;
    if (nodeHash) nodeHash.textContent = node.hash;
    if (nodeStatus) {
        nodeStatus.textContent = node.status === 'warning' ? '⚠️ Gap Detected' : '✓ Verified';
        nodeStatus.className = node.status === 'warning' ? 'warning-badge' : 'detail-value';
    }
}

function closeDetailsPanel() {
    const panel = document.getElementById('custodyDetailsPanel');
    if (panel) panel.classList.add('hidden');
}

function updateCustodyStats() {
    const totalNodes = document.getElementById('custodyTotalNodes');
    const verifiedNodes = document.getElementById('custodyVerifiedNodes');
    const gapCount = document.getElementById('custodyGapCount');
    
    if (totalNodes) totalNodes.textContent = custodyGraph.nodes.length;
    if (verifiedNodes) {
        const verified = custodyGraph.nodes.filter(n => n.status === 'verified').length;
        verifiedNodes.textContent = verified;
    }
    if (gapCount) {
        const gaps = custodyGraph.edges.filter(e => {
            const delta = e.delta;
            return delta && (parseInt(delta) > 4 || (delta.includes('h') && parseInt(delta) > 4));
        }).length;
        gapCount.textContent = gaps;
    }
}

function resizeCanvas() {
    if (!custodyGraph.canvas) return;
    const container = custodyGraph.canvas.parentElement;
    custodyGraph.canvas.width = container.clientWidth;
    custodyGraph.canvas.height = container.clientHeight;
    drawGraph();
}

window.addEventListener('resize', () => {
    resizeCanvas();
});