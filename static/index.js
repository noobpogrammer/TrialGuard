let c = art.getContext('2d');
art.width = 1300;
art.height = 1200
for (let i = 0; i < 115; i++) {
    c.beginPath()
    for (let j = 0; j <= 800; j++) {
        let t = j * Math.PI / 400,
            u = i / 114,
            r = 405 + 110 * Math.sin(t * 3 + u * 3) + 65 * Math.cos(2 * t - u * 4)
        c.lineTo(680 + r * Math.cos(t) * 1.24 + 200 * (u - .5), 680 + r * Math.sin(t) * .76 + 280 * (u - .5) - 150 * Math.cos(t))
    }
    c.strokeStyle = 'rgba(' + Math.round(130 + 120 * i / 115) + ',235,255,.48)';
    c.lineWidth = 1.65;
    c.stroke()
}
let f = signup,
    o = f.querySelector('output')
for (let i = 1; i <= 5; i++) f.payment.add(new Option('Payment_00' + i, i))
f.onsubmit = async e => {
    e.preventDefault();
    let btn = f.querySelector('button');
    btn.disabled = true
    try {
        localStorage.nova ||= crypto.randomUUID()
        let res = await fetch('/api', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                name: f.person.value,
                email: f.email.value,
                browser: localStorage.nova,
                payment: +f.payment.value,
                phone: f.phone.checked
            })
        })
        o.textContent = res.status >= 500 ? 'Service unavailable. Try again.' : await res.text()
    } catch {
        o.textContent = 'Could not submit. Check your connection and browser storage.'
    } finally {
        btn.disabled = false
    }
}
f.oninput = () => o.textContent = ''
