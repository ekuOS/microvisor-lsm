import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

const base = (process.env.DOCS_BASE_PATH ?? "").replace(/\/$/, "");
const dist = new URL("./dist/", import.meta.url);
const read = (path) => readFileSync(new URL(path, dist), "utf8");

assert.ok(read("index.html").includes(`url=${base}/en`), "Missing root redirect");
const search = JSON.parse(read("api/search.json"));

for (const locale of ["en", "ja", "zh-CN"]) {
  const html = read(`${locale}/index.html`);
  assert.ok(new RegExp(`<html\\b[^>]*\\blang="${locale}"`).test(html), `Wrong language: ${locale}`);
  assert.ok(search.raw[locale], `Missing search index: ${locale}`);

  for (const file of ["microvisor-rules-linux-x86_64.tar.gz", "SHA256SUMS"]) {
    assert.ok(html.includes(`href="${base}/downloads/${file}"`), `Missing download link: ${locale}/${file}`);
  }

  for (const [, url] of html.matchAll(/<(?:a|link|script|img)\b[^>]*\b(?:href|src)="(\/[^/"#?][^"#?]*)"/g)) {
    assert.ok(url.startsWith(`${base}/`), `Invalid Pages base: ${url}`);
    const path = url.slice(base.length + 1);
    assert.ok(
      existsSync(new URL(path, dist)) || existsSync(new URL(`${path}/index.html`, dist)),
      `Missing Pages file: ${url}`,
    );
  }
}
