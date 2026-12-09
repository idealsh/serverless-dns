// Builds a trie of only the blocklists in TRIM_BLOCKLISTS (csv of ids, ex: "170")
// so it fits a Worker's 128MB; the full trie (~135MB) does not.
// Run after `npm i` (pre.sh writes src/u6-filetag.json). Output:
//   blocklist-assets/blocklists/<ts>/u6/{td,rd}.txt (deployed as Workers static assets)
//   src/u6-basicconfig.json (bundled into the worker)
import { build } from "@serverless-dns/trie";
import { createTrie } from "@serverless-dns/trie/ftrie.js";
import { flagsToTags } from "@serverless-dns/trie/stamp.js";
import fs from "node:fs";

const ids = (process.env.TRIM_BLOCKLISTS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
if (ids.length === 0) {
  console.log("trim: TRIM_BLOCKLISTS not set; keeping full blocklists");
  process.exit(0);
}

const ftfile = "./src/u6-filetag.json";
const bcfile = "./src/u6-basicconfig.json";
const ft = JSON.parse(fs.readFileSync(ftfile, "utf8"));
const now = Date.now();
const ts = `${new Date(now).getUTCFullYear()}/${now}`;
// path mirrors CF_BLOCKLIST_URL (cfstore.rethinkdns.com/blocklists/) as the
// assets binding matches on url path; see fileFetch in src/plugins/rethinkdns/main.js
const outdir = `./blocklist-assets/blocklists/${ts}/u6/`;
const indir = "./blocklist-assets/in/";
fs.mkdirSync(outdir, { recursive: true });
fs.mkdirSync(indir, { recursive: true });

// handles the domains, hosts, wildcard (*.x) and basic abp (||x^) formats
function domainOf(line) {
  if (line.includes("##") || line.includes("#@#")) return null; // abp cosmetic
  line = line.split("#")[0].trim();
  if (!line || line.startsWith("!") || line.startsWith("@@")) return null;
  const tok = line
    .split(/\s+/)
    .pop()
    .toLowerCase()
    .replace(/^(\|\||\*\.)/, "")
    .replace(/\^$/, "");
  if (!/^[a-z0-9._-]+\.[a-z0-9-]+$/.test(tok) || /^[\d.]+$/.test(tok)) {
    return null;
  }
  return tok;
}

const infiles = [];
const samples = {};
for (const id of ids) {
  const entry = ft[id];
  if (!entry) throw new Error(`trim: no blocklist with id ${id} in ${ftfile}`);
  const urls = [].concat(entry.url);
  const doms = new Set();
  for (const u of urls) {
    const res = await fetch(u);
    if (!res.ok) throw new Error(`trim: ${id} ${u} http ${res.status}`);
    for (const l of (await res.text()).split("\n")) {
      const d = domainOf(l);
      if (d) doms.add(d);
    }
  }
  // an empty or tiny list means a broken download, not an empty blocklist
  if (doms.size < 10) {
    throw new Error(`trim: ${id} has only ${doms.size} domains`);
  }
  console.log("trim:", id, entry.vname, doms.size, "domains");
  // the trie builder takes the blocklist id from the file name
  const f = `${indir}${id}.txt`;
  fs.writeFileSync(f, [...doms].join("\n"));
  infiles.push(f);
  samples[id] = [...doms].slice(0, 3);
}

await build(infiles, outdir, ft, { useCodec6: true, optflags: true });

// trie's build() does not await its fs.writeFile calls, so finish once the
// event loop has drained (all writes done)
process.once("beforeExit", () => {
  const bc = JSON.parse(fs.readFileSync(outdir + "basicconfig.json", "utf8"));
  bc.timestamp = ts;
  const td = fs.readFileSync(outdir + "td.txt");
  const rd = fs.readFileSync(outdir + "rd.txt");

  // self-check: sampled domains (and their subdomains) must hit their list
  const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  const t = createTrie(ab(td), ab(rd), bc);
  for (const [id, doms] of Object.entries(samples)) {
    for (const d of doms) {
      for (const q of [d, "sub." + d]) {
        const m = t.lookup(t.transform(q));
        const hit =
          m && [...m.values()].some((v) => flagsToTags(v).includes(+id));
        if (!hit) {
          throw new Error(`trim: self-check: ${q} not blocked by ${id}`);
        }
      }
    }
  }

  fs.writeFileSync(bcfile, JSON.stringify(bc));
  for (const f of ["basicconfig.json", "filetag.json", "filetag-legacy.json"]) {
    fs.rmSync(outdir + f);
  }
  fs.rmSync(indir, { recursive: true });
  console.log("trim: ok", ts, "td", td.length, "rd", rd.length);
});
