const { compile } = require("@tailwindcss/node");
const fs = require("fs");
const path = require("path");

function getFiles(dir) {
  let results = [];
  const list = fs.readdirSync(dir);
  list.forEach(file => {
    const full = path.join(dir, file);
    const stat = fs.statSync(full);
    if (stat && stat.isDirectory()) {
      results = results.concat(getFiles(full));
    } else if (file.endsWith(".js") || file.endsWith(".jsx")) {
      results.push(full);
    }
  });
  return results;
}

const files = [...getFiles("app"), ...getFiles("components")];
const candidates = new Set();
const candidateRegex = /[\w-[\]:/\\.%#]+/g;

files.forEach(f => {
  const content = fs.readFileSync(f, "utf8");
  const matches = content.match(candidateRegex) || [];
  matches.forEach(m => candidates.add(m));
});

// Extra candidates to guarantee complete coverage
[
  'fixed', 'inset-0', 'pointer-events-none', 'z-[-1]', 'z-10', 'z-20', 'z-50', 'z-[60]', 'z-[70]', 'z-[80]', 'z-[100]',
  'min-h-screen', 'w-full', 'h-full', 'w-screen', 'h-screen',
  'flex', 'hidden', 'block', 'inline-flex', 'grid',
  'text-white', 'text-black', 'text-slate-900', 'text-slate-800', 'text-slate-700',
  'bg-white', 'bg-black', 'bg-[#030804]', 'bg-[#040e07]', 'bg-[#041006]',
  'border', 'rounded-xl', 'rounded-2xl', 'rounded-3xl', 'rounded-full',
  'shadow-sm', 'shadow-md', 'shadow-lg', 'shadow-xl', 'shadow-2xl'
].forEach(c => candidates.add(c));

async function run() {
  const rawCss = fs.readFileSync("app/globals.src.css", "utf8");
  const compiler = await compile(rawCss, { base: process.cwd(), onDependency: () => {} });
  const compiled = compiler.build([...candidates]);
  fs.writeFileSync("app/globals.css", compiled);
  console.log(`Successfully compiled CSS (${compiled.length} bytes) to app/globals.css`);
}

run().catch(err => {
  console.error("CSS Compilation error:", err);
  process.exit(1);
});
