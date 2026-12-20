let rows = [],
    chart
const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
async function load() {
    rows = await (await fetch('/api', {
        cache: 'no-store'
    })).json()
    let counts = ['Low', 'Medium', 'High'].map(k => rows.filter(r => r.risk === k).length)
    chart?.destroy()
    metrics.innerHTML = ['Total', 'Approved', 'Pending', 'Rejected'].map((k, i) => '<article>' + k + '<strong class="' + k + '">' + (i ? rows.filter(r => r.status === k).length : rows.length) + '</strong></article>').join('') +
        '<article><canvas width="76" height="76" id="ring"></canvas><div>Risk distribution<br>' + ['Low', 'Medium', 'High'].map((k, i) => '<span class="' + k + '">' + k + ' · ' + counts[i] + '</span>').join('<br>') + '</div></article>'
    draw()
    chart = new Chart(ring, {
        type: 'doughnut',
        data: {
            datasets: [{
                data: rows.length ? counts : [1],
                backgroundColor: rows.length ? ['#56dfb4', '#ffc36a', '#ff8996'] : ['#27354b'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: false,
            animation: false,
            cutout: '74%',
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    enabled: false
                }
            }
        }
    })
}

function draw() {
    let list = rows.filter(r => (!filter.selectedIndex || filter.value === r.status) && (r.name + ' ' + r.email).toLowerCase().includes(search.value.toLowerCase()))
    historyRows.innerHTML = list.map(r => `<tr data-id="${r.id}"><td>${esc(r.name)}<small>${esc(r.email)}</small></td><td>${new Date(r.time*1000).toLocaleString()}</td><td>${r.score}%</td><td class="${r.risk}">${r.risk}</td><td><span class="${r.status}">${r.status}</span></td><td><button class="cyan">View →</button></td></tr>`).join('')
    empty.textContent = list.length ? '' : rows.length ? 'No matches.' : 'Submit a Nova AI signup to see its analysis here.'
}
search.oninput = filter.onchange = draw
historyRows.onclick = e => {
    let r = rows.find(x => x.id == e.target.closest('tr')?.dataset.id);
    if (!r) return
    details.innerHTML = `<h2>${esc(r.name)}</h2><p>${esc(r.email)} · ${r.kind}</p><b class="${r.risk}">${r.score}% ANN · ${r.risk} risk</b>
 <h3>Trial status · ${r.status}</h3><p>${r.why} ${r.risk==='Medium'&&r.status!=='Pending'?'Administrator decision: '+r.status+'.':''}</p>
 ${r.status==='Pending'?`<button class="Approved" onclick="post('Approved',${r.id})">Approve trial</button> <button class="Rejected" onclick="post('Rejected',${r.id})">Reject trial</button>`:''}
 <h3>Account links · BFS</h3><p>${esc(r.name)} ${r.path?.length ? r.path.map(x => " → shared " + esc(x.via) + " → " + esc(x.name)).join("") : " · No indirect match recorded"}</p>
 <h3>Detected signals</h3><p>${r.signals.join(' · ')}</p>
 <h3>Forward chaining</h3><ol>${r.trace.map(t=>'<li>'+esc(t)+'</li>').join('')}</ol>
 <h3>Signup data</h3><p>Browser HMAC · ${r.browser}
Network HMAC · ${r.network}
Simulated token · ${r.payment}
Phone verified · ${r.phone?'Yes':'No'}
Prior browser signups in 24 hours · ${r.recent}
Closest email name match · ${r.similarity}%</p>`
    panel.showModal();
    panel.scrollTop = 0
}
async function post(action, id) {
    let res = await fetch('/api', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            action,
            id
        })
    })
    if (!res.ok) alert('Could not update. Refresh and retry.')
    panel.close();
    await load()
}
const box = document.querySelector('#resetBox')
const trigger = document.querySelector('#reset')
const message = document.querySelector('#notice')
trigger.onclick = () => {
    message.textContent = '';
    box.showModal()
}
document.querySelector('#cancelReset').onclick = () => box.close()
document.querySelector('#erase').onclick = async () => {
    box.close()
    trigger.disabled = true
    message.textContent = 'Resetting test data…'
    try {
        const res = await fetch('/api', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                action: 'reset'
            })
        })
        if (!res.ok || await res.text() !== 'Reset complete.') throw Error()
        search.value = ''
        filter.selectedIndex = 0
        details.replaceChildren()
        await load()
        message.textContent = rows.length ? 'New registrations appeared after reset.' : 'Test data cleared.'
    } catch {
        message.textContent = 'Could not verify the reset. Refresh the dashboard to check the records.'
    } finally {
        trigger.disabled = false
    }
}
window.onfocus = load;
load()
