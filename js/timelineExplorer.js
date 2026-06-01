/**
 * Timeline Explorer - Drill-down heatmap with pattern detection
 */

let timelineExplorer = {
    zoomLevel: 'day',
    selectedDateRange: null,
    patternDetected: false,
    heatmapData: null
};

function initTimelineExplorer(incidents) {
    timelineExplorer.heatmapData = processHeatmapData(incidents);
    renderHeatmap(timelineExplorer.heatmapData);
    setupZoomControls();
    setupDateRangePicker();
}

function processHeatmapData(incidents) {
    if (!incidents || incidents.length === 0) return [];
    
    // Group incidents by hour of day
    const hourlyData = {};
    const dailyData = {};
    const weeklyData = {};
    
    incidents.forEach(incident => {
        const date = new Date(incident.start);
        const hour = date.getHours();
        const day = date.getDay();
        const week = getWeekNumber(date);
        
        if (!hourlyData[hour]) hourlyData[hour] = { count: 0, totalDuration: 0 };
        hourlyData[hour].count++;
        hourlyData[hour].totalDuration += incident.duration;
        
        if (!dailyData[day]) dailyData[day] = { count: 0, totalDuration: 0 };
        dailyData[day].count++;
        dailyData[day].totalDuration += incident.duration;
        
        const weekKey = `${date.getFullYear()}-W${week}`;
        if (!weeklyData[weekKey]) weeklyData[weekKey] = { count: 0, totalDuration: 0, week: week, year: date.getFullYear() };
        weeklyData[weekKey].count++;
        weeklyData[weekKey].totalDuration += incident.duration;
    });
    
    return { hourly: hourlyData, daily: dailyData, weekly: weeklyData };
}

function renderHeatmap(data) {
    if (!data) return;
    
    // Render hourly heatmap
    renderHourlyHeatmap(data.hourly);
    
    // Render daily heatmap
    renderDailyHeatmap(data.daily);
    
    // Render weekly heatmap
    renderWeeklyHeatmap(data.weekly);
}

function renderHourlyHeatmap(hourlyData) {
    const container = document.getElementById('hourlyHeatmap');
    if (!container) return;
    
    const hours = Array.from({ length: 24 }, (_, i) => i);
    const maxCount = Math.max(...Object.values(hourlyData).map(d => d.count), 1);
    
    let html = '<div class="heatmap-grid" style="display: grid; grid-template-columns: repeat(24, 1fr); gap: 2px;">';
    
    hours.forEach(hour => {
        const data = hourlyData[hour] || { count: 0, totalDuration: 0 };
        const intensity = Math.min(100, (data.count / maxCount) * 100);
        const color = getHeatmapColor(intensity);
        
        html += `
            <div class="heatmap-cell" 
                 data-hour="${hour}"
                 data-count="${data.count}"
                 data-duration="${data.totalDuration}"
                 style="background: ${color}; aspect-ratio: 1; border-radius: 4px; cursor: pointer;"
                 onmouseenter="showHeatmapTooltip(this, '${hour}:00', ${data.count}, ${data.totalDuration})"
                 onclick="drillDownByHour(${hour})">
                <span style="font-size: 8px; color: ${intensity > 50 ? 'white' : '#64748b'}; display: flex; align-items: center; justify-content: center; height: 100%;">
                    ${data.count > 0 ? data.count : ''}
                </span>
            </div>
        `;
    });
    
    html += '</div><div class="heatmap-labels mt-2" style="display: grid; grid-template-columns: repeat(24, 1fr); gap: 2px;">';
    hours.forEach(hour => {
        html += `<div style="font-size: 8px; text-align: center; color: #64748b;">${hour}</div>`;
    });
    html += '</div>';
    
    container.innerHTML = html;
}

function renderDailyHeatmap(dailyData) {
    const container = document.getElementById('dailyHeatmap');
    if (!container) return;
    
    const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    const maxCount = Math.max(...Object.values(dailyData).map(d => d.count), 1);
    
    let html = '<div class="heatmap-grid" style="display: grid; grid-template-columns: repeat(7, 1fr); gap: 4px;">';
    
    days.forEach((day, index) => {
        const data = dailyData[index] || { count: 0, totalDuration: 0 };
        const intensity = Math.min(100, (data.count / maxCount) * 100);
        const color = getHeatmapColor(intensity);
        
        html += `
            <div class="heatmap-cell" 
                 data-day="${index}"
                 data-count="${data.count}"
                 data-duration="${data.totalDuration}"
                 style="background: ${color}; padding: 8px; border-radius: 6px; text-align: center; cursor: pointer;"
                 onmouseenter="showHeatmapTooltip(this, '${day}', ${data.count}, ${data.totalDuration})"
                 onclick="drillDownByDay(${index})">
                <div style="font-size: 10px; font-weight: 600; color: ${intensity > 50 ? 'white' : '#e2e8f0'};">${day.slice(0, 3)}</div>
                <div style="font-size: 14px; font-weight: bold; color: ${intensity > 50 ? 'white' : '#e2e8f0'};">${data.count}</div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;
}

function renderWeeklyHeatmap(weeklyData) {
    const container = document.getElementById('weeklyHeatmap');
    if (!container) return;
    
    const weeks = Object.keys(weeklyData).sort();
    const maxCount = Math.max(...Object.values(weeklyData).map(d => d.count), 1);
    
    let html = '<div class="heatmap-grid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(60px, 1fr)); gap: 4px;">';
    
    weeks.forEach(weekKey => {
        const data = weeklyData[weekKey];
        const intensity = Math.min(100, (data.count / maxCount) * 100);
        const color = getHeatmapColor(intensity);
        
        html += `
            <div class="heatmap-cell" 
                 data-week="${weekKey}"
                 data-count="${data.count}"
                 data-duration="${data.totalDuration}"
                 style="background: ${color}; padding: 8px; border-radius: 6px; text-align: center; cursor: pointer;"
                 onmouseenter="showHeatmapTooltip(this, 'Week ${data.week}, ${data.year}', ${data.count}, ${data.totalDuration})"
                 onclick="drillDownByWeek('${weekKey}')">
                <div style="font-size: 10px; font-weight: 600; color: ${intensity > 50 ? 'white' : '#e2e8f0'};">W${data.week}</div>
                <div style="font-size: 14px; font-weight: bold; color: ${intensity > 50 ? 'white' : '#e2e8f0'};">${data.count}</div>
            </div>
        `;
    });
    
    html += '</div>';
    container.innerHTML = html;
}

function getHeatmapColor(intensity) {
    if (intensity < 20) return 'rgba(59, 130, 246, 0.1)';
    if (intensity < 40) return 'rgba(59, 130, 246, 0.3)';
    if (intensity < 60) return 'rgba(245, 158, 11, 0.5)';
    if (intensity < 80) return 'rgba(239, 68, 68, 0.7)';
    return 'rgba(220, 38, 38, 0.9)';
}

function showHeatmapTooltip(element, label, count, duration) {
    // Remove existing tooltip
    const existingTooltip = document.getElementById('heatmapTooltip');
    if (existingTooltip) existingTooltip.remove();
    
    const tooltip = document.createElement('div');
    tooltip.id = 'heatmapTooltip';
    tooltip.className = 'fixed z-50 bg-slate-900 border border-slate-700 rounded-lg p-2 text-xs';
    tooltip.style.left = (element.getBoundingClientRect().left + window.scrollX) + 'px';
    tooltip.style.top = (element.getBoundingClientRect().top + window.scrollY - 30) + 'px';
    tooltip.innerHTML = `
        <div class="font-bold text-blue-400">${label}</div>
        <div>Anomalies: ${count}</div>
        <div>Total Duration: ${Math.floor(duration / 60)}m ${duration % 60}s</div>
    `;
    
    document.body.appendChild(tooltip);
    
    element.addEventListener('mouseleave', () => {
        const t = document.getElementById('heatmapTooltip');
        if (t) t.remove();
    }, { once: true });
}

function drillDownByHour(hour) {
    if (!window.lastScanResults) return;
    
    const filteredIncidents = window.lastScanResults.incidents.filter(incident => {
        const incHour = new Date(incident.start).getHours();
        return incHour === hour;
    });
    
    showFilteredResults(filteredIncidents, `Hour: ${hour}:00 - ${hour + 1}:00`);
}

function drillDownByDay(dayIndex) {
    if (!window.lastScanResults) return;
    
    const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    const filteredIncidents = window.lastScanResults.incidents.filter(incident => {
        const incDay = new Date(incident.start).getDay();
        return incDay === dayIndex;
    });
    
    showFilteredResults(filteredIncidents, `Day: ${days[dayIndex]}`);
}

function drillDownByWeek(weekKey) {
    if (!window.lastScanResults) return;
    
    const [year, weekNum] = weekKey.split('-W');
    const filteredIncidents = window.lastScanResults.incidents.filter(incident => {
        const incDate = new Date(incident.start);
        const incWeek = getWeekNumber(incDate);
        return incWeek === parseInt(weekNum) && incDate.getFullYear() === parseInt(year);
    });
    
    showFilteredResults(filteredIncidents, `Week ${weekNum}, ${year}`);
}

function getWeekNumber(date) {
    const d = new Date(date);
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() + 3 - (d.getDay() + 6) % 7);
    const week1 = new Date(d.getFullYear(), 0, 4);
    return 1 + Math.round(((d - week1) / 86400000 - 3 + (week1.getDay() + 6) % 7) / 7);
}

function showFilteredResults(incidents, title) {
    const modal = document.getElementById('drilldownModal');
    if (!modal) {
        createDrilldownModal();
    }
    
    const modalTitle = document.getElementById('drilldownTitle');
    const modalBody = document.getElementById('drilldownBody');
    
    if (modalTitle) modalTitle.textContent = title;
    
    if (modalBody) {
        if (incidents.length === 0) {
            modalBody.innerHTML = '<div class="text-center text-slate-500 py-8">No anomalies found in this time range</div>';
        } else {
            modalBody.innerHTML = `
                <div class="space-y-2 max-h-96 overflow-y-auto">
                    ${incidents.map((inc, i) => `
                        <div class="bg-slate-800 rounded-lg p-3 border-l-4 ${inc.severity === 'CRITICAL' ? 'border-red-500' : 'border-yellow-500'}">
                            <div class="flex justify-between items-start">
                                <div>
                                    <span class="text-xs font-bold ${inc.severity === 'CRITICAL' ? 'text-red-400' : 'text-yellow-400'}">#${i + 1}</span>
                                    <span class="text-xs text-slate-300 ml-2">${inc.start} → ${inc.end}</span>
                                </div>
                                <span class="text-xs font-bold text-white">${inc.duration}s</span>
                            </div>
                            <p class="text-[10px] text-slate-400 mt-1">${inc.details || 'No additional details'}</p>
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
        <div id="drilldownModal" class="fixed inset-0 hidden items-center justify-center bg-black/80 backdrop-blur-md z-[400]" onclick="closeDrilldownModal()">
            <div class="bg-slate-900 rounded-xl max-w-2xl w-full max-h-[80vh] overflow-hidden border border-slate-700" onclick="event.stopPropagation()">
                <div class="flex justify-between items-center p-4 border-b border-slate-700">
                    <h3 id="drilldownTitle" class="text-sm font-bold text-white">Drilldown Results</h3>
                    <button onclick="closeDrilldownModal()" class="text-slate-400 hover:text-white transition-colors">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
                <div id="drilldownBody" class="p-4 overflow-y-auto" style="max-height: 60vh;">
                    <div class="text-center text-slate-500 py-8">Loading...</div>
                </div>
                <div class="p-4 border-t border-slate-700">
                    <button onclick="closeDrilldownModal()" class="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm font-bold transition-colors">Close</button>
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

function setupZoomControls() {
    const zoomBtns = document.querySelectorAll('.zoom-btn');
    zoomBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const level = btn.dataset.zoom;
            timelineExplorer.zoomLevel = level;
            renderHeatmap(timelineExplorer.heatmapData);
        });
    });
}

function setupDateRangePicker() {
    // To be implemented - date range picker for filtering
}

// Initialize when dashboard loads
document.addEventListener('DOMContentLoaded', () => {
    if (window.lastScanResults && window.lastScanResults.incidents) {
        initTimelineExplorer(window.lastScanResults.incidents);
    }
});