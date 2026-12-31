// The row "Internet" on the Run Management page: ui/static/run.js and internet.js with a small stand-in for the page.
// macos/selftest.py runs it. Each line is "ok <what>" or "FAIL <what>".
"use strict";
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const STATIC = path.join(__dirname, "..", "ui", "static");

let failed = false;
function check(what, good) { console.log(`${good ? "ok" : "FAIL"} ${what}`); failed ||= !good; }

function page(info, answer) {
  const timers = [], asked = [];
  const el = (tag, attrs = {}, ...children) => ({ tag, ...attrs, className: attrs.class || "", textContent: attrs.text || "", isConnected: true, hidden: false,
    children: children.flat().filter(Boolean) });
  const row = (id) => () => el("div", { id });
  const at = { el, asked, shown: null, S: { info, observation: true }, console,
    infoButton: (about, words) => el("button", { about, words }), managementPage: (node) => { at.shown = node; },
    watchNodes: row("row-watch"), commandsOn: () => true, checkpointsEnabled: () => false, messagesDisabled: () => true, part: row("part"),
    api: async (where) => { asked.push(["GET", where]); return answer; }, post: async (where, body) => { asked.push(["POST", where, body]); return answer; },
    setTimeout: (act) => timers.push(act), clearTimeout: () => {} };
  vm.createContext(at);
  for (const name of ["run.js", "internet.js"]) vm.runInContext(fs.readFileSync(path.join(STATIC, name), "utf8"), at, { filename: name });
  at.next = () => timers.shift()();
  return at;
}
const find = (node, id) => (node.id === id ? node : (node.children || []).map((one) => find(one, id)).find(Boolean));
const help = (row) => row.children[0].children[1].words;

(async () => {
  for (const [when, carried] of [["works", true], ["is stopped", false]]) {
    const at = page({ live: true, world: "sandbox" }, { has: true, state: "on", on: true, carried, words: "" });
    at.onlyRun();
    const first = at.shown.children[0], toggle = find(first, "run-internet") || {};
    check(`the switch is at the top of the Mac window's page while the run ${when}`, first.id === "row-internet");
    await at.next();
    check(`it can be used while the run ${when}`, toggle.checked === true && toggle.disabled === false && !first.hidden);
    await toggle.onchange.call(toggle, toggle.checked = false);
    check(`it switches by /api/internet while the run ${when}`, JSON.stringify(at.asked.at(-1)) === '["POST","/api/internet",{"on":false}]');
  }

  const late = { has: true, state: "not confirmed", on: false, carried: false, words: "take it as still on" };
  const mac = page({ live: true, world: "sandbox" }, late);
  mac.onlyRun();
  await mac.next();
  const words = find(mac.shown, "internet-words");
  check("not confirmed is a warning in the Mac window", words.className.includes("problem") && words.textContent === late.words);
  check("not confirmed never stands as off in the Mac window", find(mac.shown, "run-internet").checked === true);
  check("the help for a sandbox names no computer", !/computer/.test(help(mac.shown.children[0])) && /sandbox/.test(help(mac.shown.children[0])));

  for (const info of [{ live: true, world: "vm" }, { live: true, world: "none" }, { live: false, world: "sandbox" }]) {
    const at = page(info, late);
    at.onlyRun();
    check(`no switch there for world ${info.world}, live ${info.live}`, !find(at.shown, "row-internet"));
  }

  const windows = page({ live: true, world: "vm" }, late), row = windows.internetRow();
  await windows.next();
  check("the Windows row keeps its help and its switch", help(row).startsWith("Off cuts at once what is open: a download in its computer breaks off.") && find(row, "run-internet").checked === false);
  process.exitCode = failed ? 1 : 0;
})().catch((error) => { console.error(error); process.exitCode = 1; });
