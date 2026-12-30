// Exercise a real browser through CONNECT. Inspect the HTTP/2 connection, not just the page URL.
const assert = require('node:assert/strict')
const { chromium } = require('playwright')
const [site, pin, proxy, digest] = process.argv.slice(2)

async function review() {
  const video = document.body.appendChild(document.createElement('video'))
  video.muted = true
  const frame = target => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('no video frame at ' + target)), 12000)
    function check(now, meta) {
      if (target !== 0 && Math.abs(meta.mediaTime - target) > 0.25) {
        video.requestVideoFrameCallback(check)
        return
      }
      clearTimeout(timer)
      resolve({ media: meta.mediaTime, ms: Math.round(performance.now() - start) })
    }
    const start = performance.now()
    video.requestVideoFrameCallback(check)
    if (target !== 0) video.currentTime = target
  })
  const first = frame(0)
  video.src = '/sample.webm'
  await video.play()
  const ready = await first
  const bytes = new Uint8Array(8 * 1024 * 1024)
  for (let i = 0; i < bytes.length; i++) bytes[i] = i & 255
  const began = performance.now()
  const upload = fetch('/api/save', { method: 'POST', body: bytes }).then(async reply => {
    if (reply.status !== 201) throw new Error('upload returned ' + reply.status)
    const echoed = new Uint8Array(await reply.arrayBuffer())
    if (echoed.length !== bytes.length || !echoed.every((b, i) => b === bytes[i])) {
      throw new Error('upload echo mismatch')
    }
    return Math.round(performance.now() - began)
  })
  const file = await fetch('/archive')
  if (!file.ok) throw new Error('download returned ' + file.status)
  const download = file.arrayBuffer().then(async data => {
    const ms = Math.round(performance.now() - began)
    const hash = await crypto.subtle.digest('SHA-256', data)
    return { ms, sha256: [...new Uint8Array(hash)].map(v => v.toString(16).padStart(2, '0')).join('') }
  })

  const seeks = []
  for (const target of [31, 6, 40]) {
    seeks.push({ target, ...await frame(target) })
  }
  video.pause()
  const [echoMs, archive] = await Promise.all([upload, download])
  return { firstMs: ready.ms, seeks, echoMs, archive, dropped: video.getVideoPlaybackQuality().droppedVideoFrames }
}

async function main() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN,
    args: [
      '--disable-background-networking', '--disable-quic',
      '--proxy-server=' + proxy, '--proxy-bypass-list=<-loopback>',
      '--ignore-certificate-errors-spki-list=' + pin
    ]
  })
  try {
    const page = await browser.newPage()
    const session = await page.context().newCDPSession(page)
    const requests = new Map()
    await session.send('Network.enable')
    session.on('Network.requestWillBeSent', ({ requestId, request, timestamp }) => {
      if (request.url.startsWith(site + '/')) {
        requests.set(requestId, { path: new URL(request.url).pathname, start: timestamp })
      }
    })
    session.on('Network.responseReceived', ({ requestId, response }) => {
      const r = requests.get(requestId)
      if (r) r.response = response
    })
    session.on('Network.loadingFinished', ({ requestId, timestamp }) => {
      const r = requests.get(requestId)
      if (r) r.end = timestamp
    })
    await page.goto(site, { timeout: 12000 })
    assert.equal(await page.title(), 'Review')
    const result = await page.evaluate(review)
    assert.equal(result.archive.sha256, digest)
    const all = [...requests.values()]
    const save = all.find(r => r.path === '/api/save')
    const file = all.find(r => r.path === '/archive')
    const timing = save.response.timing
    const sent = timing.requestTime + timing.sendEnd / 1000
    const receiving = file.response.timing.requestTime + file.response.timing.receiveHeadersEnd / 1000
    const ranges = all.filter(r => {
      if (r.path !== '/sample.webm' || r.response?.status !== 206) return false
      const header = new Headers(r.response.headers).get('content-range')
      const t = r.response.timing
      return /^bytes [1-9]/i.test(header) && r.start > Math.max(save.start, receiving) &&
        t.requestTime + t.receiveHeadersEnd / 1000 < Math.min(sent, file.end)
    })
    assert.ok(ranges.length, 'no video range response overlapped both transfers')
    for (const { response } of [save, file, ...ranges]) {
      assert.equal(response.protocol, 'h2')
      assert.equal(response.connectionId, save.response.connectionId)
    }
    console.log(JSON.stringify({ utc: new Date().toISOString(), browser: browser.version(), protocol: 'h2',
      overlappingRanges: ranges.length, sendMs: Math.round(timing.sendEnd), ...result }))
  } finally {
    await browser.close()
  }
}

main().catch(err => {
  console.error(err)
  process.exitCode = 1
})
