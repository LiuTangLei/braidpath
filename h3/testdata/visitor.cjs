// Run in an isolated headless Chromium profile. Trust only this fixture's extra key.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const { setTimeout: delay } = require('node:timers/promises')
const { chromium } = require('playwright')

const [site, pin, protocol] = process.argv.slice(2)

async function visit(browser) {
  const page = await browser.newPage()
  const session = await page.context().newCDPSession(page)
  await session.send('Network.enable')
  const protocols = []
  session.on('Network.responseReceived', ({ response }) => {
    if (response.url.startsWith(site + '/')) protocols.push(response.protocol)
  })
  const response = await page.goto(site, { timeout: 12000 })
  assert.equal(response.status(), 200)
  assert.equal(await page.title(), 'Workspace')
  fs.writeFileSync(protocol + '.ready', '')
  const end = Date.now() + 30000
  while (!fs.existsSync('start')) {
    assert.ok(Date.now() < end, 'download did not start')
    await delay(40)
  }

  const versions = []
  for (let step = 0; step < 30; step++) {
    const rev = await page.evaluate(async ({ step, protocol }) => {
      const text = protocol + '/' + step
      const offset = step * 193
      const [version, saved, file] = await Promise.all([
        fetch('/version?i=' + step),
        fetch('/api/save?i=' + step, { method: 'POST', body: text }),
        fetch('/book?i=' + step, { headers: { Range: `bytes=${offset}-${offset + 4095}` } })
      ])
      const bytes = new Uint8Array(await file.arrayBuffer())
      if (saved.status !== 201 || await saved.text() !== text) throw Error('POST mismatch')
      if (file.status !== 206 || bytes.length !== 4096 ||
          !bytes.every((n, i) => n === (offset + i) % 251)) throw Error('range mismatch')
      if (version.status !== 200) throw Error('version request failed')
      return version.text()
    }, { step, protocol })
    versions.push(rev)
    if (step === 6) fs.writeFileSync(protocol + '.active', '')
    await delay(92)
  }
  assert.deepEqual([...new Set(versions)], ['before', 'after'])
  assert.equal(versions.at(-1), 'after')
  assert.equal(protocols.length, 91)
  assert.deepEqual([...new Set(protocols)], [protocol])
  console.log(JSON.stringify({ utc: new Date().toISOString(), protocol, browser: browser.version(),
    requests: protocols.length, after: versions.filter(v => v === 'after').length }))
}

async function main() {
  const args = [
    '--no-proxy-server', '--disable-background-networking',
    '--host-resolver-rules=MAP localhost 127.0.0.1, MAP * ~NOTFOUND',
    '--ignore-certificate-errors-spki-list=' + pin
  ]
  if (protocol === 'h3') args.push('--enable-quic', '--origin-to-force-quic-on=' + new URL(site).host)
  else args.push('--disable-quic')
  const browser = await chromium.launch({ args, executablePath: process.env.CHROME_BIN })
  try {
    await visit(browser)
  } finally {
    await browser.close()
  }
}

main().catch(err => {
  console.error(err)
  process.exitCode = 1
})
