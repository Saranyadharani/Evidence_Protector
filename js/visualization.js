// Clean Heatmap Visualization
let currentHeatmapData = null;

function renderHeatmap(incidents) {
    if (!incidents || incidents.length === 0) return;
    
    currentHeatmapData = incidents;
    
    // Process data
    const hourlyData = processHourlyData(incidents);
    const dailyData = processDailyData(incidents);
    const weeklyData = processWeeklyData(incidents);
    
    // Render hourly view (default)
    renderHourlyView(hourlyData);
    
    // Setup controls
    setupHeatmapControls(hourlyData, dailyData, weeklyData);
}

function processHourlyData(incidents) {
    const hourly = Array(24).fill(0);
    incidents.forEach(inc => {
        const hour = new Date(inc.start).getHours();
        hourly[hour]++;
    });
    const maxCount = Math.max(...hourly, 1);
    return { data: hourly, max: maxCount };
}

function processDailyData(incidents) {
    const daily = Array(7).fill(0);
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    incidents.forEach(inc => {
        const day = new Date(inc.start).getDay();
        daily[day]++;
    });
    const maxCount = Math.max(...daily, 1);
    return { data: daily, labels: days, max: maxCount };
}

function processWeeklyData(incidents) {
    const weekly = {};
    incidents.forEach(inc => {
        const date = new Date(inc.start);
        const weekNum = getWeekNumber(date);
        const year = date.getFullYear();
        const key = `${year}-W${weekNum}`;
        weekly[key] = (weekly[key] || 0) + 1;
    });
    return weekly;
}

function getWeekNumber(date) {
    const d = new Date(date);
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() + 3 - (d.getDay() + 6) % 7);
    const week1 = new Date(d.getFullYear(), 0, 4);
    return 1 + Math.round(((d - week1) / 86400000 - 3 + (week1.getDay() + 6) % 7) / 7);
}

function getHeatmapColor(count, max) {
    const intensity = count / max;
    if (intensity === 0) return '#1e293b';
    if (intensity < 0.25) return '#3b82f6';
    if (intensity < 0.5) return '#f59e0b';
    if (intensity < 0.75) return '#ef4444';
    return '#dc2626';
}

function getTextColor(count, max) {
    const intensity = count / max;
    return intensity > 0.5 ? 'white' : '#94a3b8';
}

function renderHourlyView(hourlyData) {
    const container = document.getElementById('hourlyHeatmap');
    if (!container) return;
    
    const hours = Array.from({ length: 24 }, (_, i) => i);
    let html = '<div class="heatmap-grid heatmap-hourly">';
    
    hours.forEach(hour => {
        const count = hourlyData.data[hour];
        const bgColor = getHeatmapColor(count, hourlyData.max);
        const textColor = getTextColor(count, hourlyData.max);
        html += `
            <div class="heatmap-cell" 
                 style="background: ${bgColor}; color: ${textColor};"
                 onmouseenter="showHeatmapTooltip(this, '${hour}:00', ${count})"
                 onclick="drillDownByHour(${hour})">
                ${count > 0 ? count : ''}
            </div>
        `;
    });
    
    html += '</div><div class="heatmap-grid heatmap-hourly" style="margin-top: 4px;">';
    hours.forEach(hour => {
        html += `<div class="heatmap-label">${hour}</div>`;
    });
    html += '</div>';
    
    container.innerHTML = html;
}

function renderDailyView(dailyData) {
    const container = document.getElementById('dailyHeatmap');
    if (!container) return;
    
    let html = '<div class="heatmap-grid heatmap-daily">';
    
    dailyData.labels.forEach((day, index) => {
        const count = dailyData.data[index];
        const bgColor = getHeatmapColor(count, dailyData.max);
        const textColor = getTextColor(count, dailyData.max);
        html += `
            <div class="heatmap-cell" 
                 style="background: ${bgColor}; color: ${textColor}; padding: 12px;"
                 onmouseenter="showHeatmapTooltip(this, '${day}', ${count})"
                 onclick="drillDownByDay(${index})">
                <div style="font-size: 11px; font-weight: 600;">${day}</div>
                <div style="font-size: 14px; font-weight: 700;">${count}</div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;
}

function renderWeeklyView(weeklyData) {
    const container = document.getElementById('weeklyHeatmap');
    if (!container) return;
    
    const weeks = Object.keys(weeklyData).sort();
    const maxCount = Math.max(...Object.values(weeklyData), 1);
    
    let html = '<div class="heatmap-grid heatmap-weekly">';
    
    weeks.forEach(week => {
        const count = weeklyData[week];
        const bgColor = getHeatmapColor(count, maxCount);
        const textColor = getTextColor(count, maxCount);
        html += `
            <div class="heatmap-cell" 
                 style="background: ${bgColor}; color: ${textColor}; padding: 8px;"
                 onmouseenter="showHeatmapTooltip(this, '${week}', ${count})"
                 onclick="drillDownByWeek('${week}')">
                <div style="font-size: 10px; font-weight: 600;">${week}</div>
                <div style="font-size: 14px; font-weight: 700;">${count}</div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;
}

function setupHeatmapControls(hourlyData, dailyData, weeklyData) {
    const btnHourly = document.getElementById('heatmapHourlyBtn');
    const btnDaily = document.getElementById('heatmapDailyBtn');
    const btnWeekly = document.getElementById('heatmapWeeklyBtn');
    
    if (btnHourly) {
        btnHourly.onclick = () => {
            document.getElementById('hourlyView').classList.remove('hidden');
            document.getElementById('dailyView').classList.add('hidden');
            document.getElementById('weeklyView').classList.add('hidden');
            btnHourly.classList.add('active');
            btnDaily.classList.remove('active');
            btnWeekly.classList.remove('active');
            renderHourlyView(hourlyData);
        };
    }
    
    if (btnDaily) {
        btnDaily.onclick = () => {
            document.getElementById('hourlyView').classList.add('hidden');
            document.getElementById('dailyView').classList.remove('hidden');
            document.getElementById('weeklyView').classList.add('hidden');
            btnDaily.classList.add('active');
            btnHourly.classList.remove('active');
            btnWeekly.classList.remove('active');
            renderDailyView(dailyData);
        };
    }
    
    if (btnWeekly) {
        btnWeekly.onclick = () => {
            document.getElementById('hourlyView').classList.add('hidden');
            document.getElementById('dailyView').classList.add('hidden');
            document.getElementById('weeklyView').classList.remove('hidden');
            btnWeekly.classList.add('active');
            btnHourly.classList.remove('active');
            btnDaily.classList.remove('active');
            renderWeeklyView(weeklyData);
        };
    }
}

function showHeatmapTooltip(element, label, count) {
    let tooltip = document.getElementById('heatmapTooltip');
    if (!tooltip) {
        tooltip = document.createElement('div');
        tooltip.id = 'heatmapTooltip';
        tooltip.className = 'fixed z-50 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs';
        tooltip.style.pointerEvents = 'none';
        document.body.appendChild(tooltip);
    }
    
    const rect = element.getBoundingClientRect();
    tooltip.style.left = (rect.left + rect.width / 2 - 50) + 'px';
    tooltip.style.top = (rect.top - 35) + 'px';
    tooltip.innerHTML = `<div class="font-bold text-blue-400">${label}</div><div>Anomalies: ${count}</div>`;
    tooltip.style.display = 'block';
    
    element.onmouseleave = () => { tooltip.style.display = 'none'; };
}

function drillDownByHour(hour) {
    if (!currentHeatmapData) return;
    const filtered = currentHeatmapData.filter(inc => new Date(inc.start).getHours() === hour);
    showDrilldownModal(filtered, `Hour: ${hour}:00 - ${hour + 1}:00`);
}

function drillDownByDay(dayIndex) {
    if (!currentHeatmapData) return;
    const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    const filtered = currentHeatmapData.filter(inc => new Date(inc.start).getDay() === dayIndex);
    showDrilldownModal(filtered, `Day: ${days[dayIndex]}`);
}

function drillDownByWeek(weekKey) {
    if (!currentHeatmapData) return;
    const filtered = currentHeatmapData.filter(inc => {
        const date = new Date(inc.start);
        const weekNum = getWeekNumber(date);
        return `${date.getFullYear()}-W${weekNum}` === weekKey;
    });
    showDrilldownModal(filtered, `Week: ${weekKey}`);
}

function showDrilldownModal(incidents, title) {
    const modal = document.getElementById('drilldownModal');
    if (!modal) {
        createDrilldownModal();
    }
    
    const modalTitle = document.getElementById('drilldownTitle');
    const modalBody = document.getElementById('drilldownBody');
    
    if (modalTitle) modalTitle.textContent = title;
    
    if (modalBody) {
        if (incidents.length === 0) {
            modalBody.innerHTML = '<div class="text-center text-slate-500 py-8">No anomalies found</div>';
        } else {
            modalBody.innerHTML = `
                <div class="space-y-2 max-h-96 overflow-y-auto">
                    ${incidents.map((inc, i) => `
                        <div class="bg-slate-800 rounded-lg p-3 border-l-4 ${inc.severity === 'CRITICAL' ? 'border-red-500' : 'border-yellow-500'}">
                            <div class="flex justify-between">
                                <span class="text-xs font-bold ${inc.severity === 'CRITICAL' ? 'text-red-400' : 'text-yellow-400'}">#${i + 1}</span>
                                <span class="text-xs text-white">${inc.duration}s</span>
                            </div>
                            <div class="text-[10px] text-slate-300 mt-1">${inc.start} → ${inc.end}</div>
                            <p class="text-[9px] text-slate-400 mt-1">${inc.details || 'Temporal anomaly detected'}</p>
                        </div>
                    `).join('')}
                </div>
            `;
        }
    }
    
    const modalEl = document.getElementById('drilldownModal');
    if (modalEl) {
        modalEl.classList.remove('hidden');
        modalEl.classList.add('flex');
    }
}

function createDrilldownModal() {
    const modalHtml = `
        <div id="drilldownModal" class="fixed inset-0 hidden items-center justify-center bg-black/80 z-[400]" onclick="closeDrilldownModal()">
            <div class="bg-slate-900 rounded-xl max-w-lg w-full mx-4 max-h-[80vh] overflow-hidden border border-slate-700" onclick="event.stopPropagation()">
                <div class="flex justify-between items-center p-4 border-b border-slate-700">
                    <h3 id="drilldownTitle" class="text-sm font-bold text-white">Drilldown Results</h3>
                    <button onclick="closeDrilldownModal()" class="text-slate-400 hover:text-white">✕</button>
                </div>
                <div id="drilldownBody" class="p-4 overflow-y-auto" style="max-height: 60vh;"></div>
                <div class="p-4 border-t border-slate-700">
                    <button onclick="closeDrilldownModal()" class="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm font-bold">Close</button>
                </div>
            </div>
        </div>
    `;
    document.body.insertAdjacentHTML('beforeend', modalHtml);
}

function closeDrilldownModal() {
    const modal = document.getElementById('drilldownModal');
    if (modal) {
        modal.classList.add('hidden');
        modal.classList.remove('flex');
    }
}