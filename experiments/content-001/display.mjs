// Optional, host-side display check. Never view arbitrary downloaded HTML.
import {strict as assert} from 'node:assert';
import {createHash} from 'node:crypto';
import {readFile, writeFile, mkdtemp} from 'node:fs/promises';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {chromium} from 'playwright';

const digest = '19fa8e0887596976fd5aa94216171aa2a42754756fe85a5f309352ab1dad3ed8';
const hash = data => createHash('sha256').update(data).digest('hex');
const original = await readFile(new URL('page.html', import.meta.url));
assert.equal(hash(original), digest);
const sources = {original};
for (const worker of ['python', 'go']) {
    const data = await readFile(new URL(`evidence/${worker}/received.html`, import.meta.url));
    assert(data.equals(original), 'Unexpected document');
    sources[worker] = data;
}

const dir = await mkdtemp(join(process.cwd(), 'display-'));
const browser = await chromium.launch({
    executablePath: process.env.CHROME,
    chromiumSandbox: true,
    headless: true,
    args: ['--disable-background-networking', '--disable-sync', '--disable-component-update']
});

async function render(src, label, width, height) {
    const context = await browser.newContext({
        javaScriptEnabled: false, offline: true, serviceWorkers: 'block', viewport: {width, height}
    });
    try {
        const requests = [];
        await context.route(/^https?:/, route => {
            requests.push(route.request().url());
            return route.abort();
        });
        const page = await context.newPage();
        await page.goto(pathToFileURL(src).href, {waitUntil:'load'});
        assert.equal(await page.locator('h1').innerText(), 'Как имя находит узел');
        assert.equal(await page.locator('article').count(), 3);
        const dims = await page.evaluate(() =>
            [document.documentElement.scrollWidth, document.documentElement.scrollHeight]);
        assert(dims[0] <= width);
        const png = await page.screenshot({path: src + '-' + label + '.png', fullPage:true});
        assert.deepEqual(requests, []);
        console.log(label, dims, hash(png));
        return png;
    } finally {
        await context.close();
    }
}

try {
    const reference = {};
    console.log(dir, browser.version());
    for (const [name, data] of Object.entries(sources)) {
        const src = join(dir, name + '.html');
        await writeFile(src, data, {flag: 'wx'});
        for (const [label, w, h] of [['desktop', 1200, 900], ['mobile', 390, 844]]) {
            const png = await render(src, label, w, h);
            if (name === 'original') reference[label] = png;
            else assert(reference[label].equals(png), 'Rendered page differs from original');
        }
    }
} finally {
    await browser.close();
}
