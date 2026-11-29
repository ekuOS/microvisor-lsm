import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

const base = (process.env.DOCS_BASE_PATH ?? "").replace(/\/$/, "");
const dist = new URL("./dist/", import.meta.url);
const read = (path) => readFileSync(new URL(path, dist), "utf8");
const packages = ["downloads/microvisor-rules-linux-x86_64.tar.gz", "downloads/SHA256SUMS"];
const repositories = [
  "signing-key.asc",
  "apt/Packages",
  "dnf/repodata/repomd.xml",
  "pacman/x86_64/ekuos-microvisor.db",
  "gentoo/amd64/23.0/multilib/systemd/Packages",
  "gentoo/amd64/23.0/llvm/systemd/Packages",
];

assert.ok(read("index.html").includes(`url=${base}/en`), "Missing root redirect");
const search = JSON.parse(read("api/search.json"));

for (const locale of ["en", "ja", "zh-CN"]) {
  assert.ok(search.raw[locale], `Missing search index: ${locale}`);
  verifyPage(`${locale}/index.html`, locale, [...packages, `${locale}/installation`]);
  verifyPage(`${locale}/installation/index.html`, locale, repositories);
  verifyPage(`${locale}/development/index.html`, locale, []);
}

function verifyPage(page, locale, links) {
  const html = read(page);
  assert.ok(new RegExp(`<html\\b[^>]*\\blang="${locale}"`).test(html), `Wrong language: ${page}`);
  for (const path of links) {
    assert.ok(html.includes(`href="${base}/${path}"`), `Missing link in ${page}: ${path}`);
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
